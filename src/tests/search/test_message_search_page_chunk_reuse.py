"""Cross-request rank-pass reuse for the paged message-search walk.

Ranking the full match set is the dominant cost of one backend search call,
and a client paging forward re-asks the backend for the same ranked pages one
request at a time: each request re-ranks the whole match set to return the
next 25 rows. The manager now memoizes each page-sized backend chunk by its
absolute cursor in the shared short-TTL result cache, so the chunks a scan
already examined are replayed without another rank pass.

These tests pin, against a real SQLite FTS5 corpus:

* every page and ``next_cursor`` of a paged walk is identical with and
  without the memo (including each row's rank-derived score);
* a warm walk spends one rank pass where the cold walk spends one per
  request;
* the memo is authz-scoped (another user/readable set never reuses it);
* a disabled cache (TTL 0) keeps the old per-request rank pass, and an
  explicit invalidation drops the memo.

The FTS execution count is the deterministic proxy for rank work: each
execution ranks the entire match set regardless of LIMIT/OFFSET.
"""

import sqlite3
import time

import pytest

from src.core.search.indexer.sqlite_fts import SQLiteFTS5Indexer
from src.core.search.manager.message_search import MessageSearchMixin
from src.core.search.query.filters import FilterProcessor
from src.core.search.query.parser import QueryParser
from src.core.search.query.ranking import RankingEngine

pytestmark = [pytest.mark.unit, pytest.mark.search]


class _SqliteDB:
    """Minimal Database-shaped adapter that counts FTS MATCH executions."""

    type = "sqlite"

    def __init__(self, conn):
        self.conn = conn
        self.match_calls = 0

    def reset_counter(self):
        self.match_calls = 0

    def execute(self, query, params=()):
        cursor = self.conn.execute(query, params or ())
        self.conn.commit()
        return cursor

    def execute_many(self, query, params_list):
        self.conn.executemany(query, params_list)
        self.conn.commit()

    def fetch_all(self, query, params=()):
        if "MATCH" in query:
            self.match_calls += 1
        return [dict(row) for row in self.conn.execute(query, params or ())]

    def fetch_one(self, query, params=()):
        row = self.conn.execute(query, params or ()).fetchone()
        return dict(row) if row else None


class _Manager(MessageSearchMixin):
    """The real paged walk with only the unrelated stages stubbed out."""

    def __init__(self, indexer, *, cache_ttl, conversations=(1,)):
        self._indexer = indexer
        self._config = {
            "result_limit": 100,
            "result_cache_ttl_seconds": cache_ttl,
        }
        self._query_parser = QueryParser()
        self._filter_processor = FilterProcessor()
        self._ranking_engine = RankingEngine()
        self._check_rate_limit = lambda user_id: None
        self._search_rate_window_started_ms = {}
        self._search_rate_count = {}
        self._get_accessible_conversations = lambda *a, **k: list(conversations)
        self._verify_results_visible = lambda uid, rows, cache=None: rows
        self._get_timestamp = lambda: 0

    def _enrich_message_results(self, results, user_id):
        return results


def _seed(conn, count, pinned_every):
    conn.execute(
        """
        CREATE VIRTUAL TABLE IF NOT EXISTS search_messages_fts USING fts5(
            message_id UNINDEXED, content, author_id UNINDEXED,
            author_username, conversation_id UNINDEXED, server_id UNINDEXED,
            channel_id UNINDEXED, created_at UNINDEXED,
            has_attachments UNINDEXED, has_embeds UNINDEXED,
            has_links UNINDEXED, mentions UNINDEXED, is_pinned UNINDEXED,
            attachment_types UNINDEXED, tokenize='porter unicode61')
        """
    )
    rows = []
    for i in range(count):
        # Vary document length so rank order is not trivially tied to rowid.
        content = "needle " + " ".join(["corpus"] * ((i * 7919) % 23))
        pinned = "1" if i % pinned_every == 0 else "0"
        rows.append(
            (
                str(10_000_000 + i),
                content,
                "7",
                "author",
                "1",
                "",
                "",
                str(1_700_000_000_000 + i),
                "0",
                "0",
                "0",
                "[]",
                pinned,
                "",
            )
        )
    conn.executemany(
        """INSERT INTO search_messages_fts
           (message_id, content, author_id, author_username, conversation_id,
            server_id, channel_id, created_at, has_attachments, has_embeds,
            has_links, mentions, is_pinned, attachment_types)
           VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        rows,
    )
    conn.commit()


@pytest.fixture
def corpus():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    db = _SqliteDB(conn)
    # Half of the hits pass the post-filter, so one 50-row backend page is
    # usually enough to fill a 25-row client page: the request stops inside
    # the prefetched window instead of consuming all of it.
    _seed(conn, count=5000, pinned_every=2)
    indexer = SQLiteFTS5Indexer(db)
    indexer.initialize()
    yield db, indexer
    conn.close()


def _walk(db, indexer, *, cache_ttl, pages=10, conversations=(1,)):
    """Walk ``pages`` pages; return (page snapshots, rank passes, cpu time)."""
    manager = _Manager(indexer, cache_ttl=cache_ttl, conversations=conversations)
    db.reset_counter()
    started = time.process_time()
    snapshots = []
    cursor = None
    for _ in range(pages):
        page = manager.search_messages_page(
            user_id=1, query="needle pinned:true", limit=25, cursor=cursor
        )
        snapshots.append(
            (
                [(r.id, r.score) for r in page.results],
                page.next_cursor,
            )
        )
        cursor = page.next_cursor
        if not cursor:
            break
    elapsed = time.process_time() - started
    return snapshots, db.match_calls, elapsed


def test_warm_walk_replays_ranked_window_with_identical_pages(corpus):
    db, indexer = corpus

    cold_pages, cold_passes, cold_elapsed = _walk(db, indexer, cache_ttl=0)
    warm_pages, warm_passes, warm_elapsed = _walk(db, indexer, cache_ttl=2.0)

    # Same rows, same order, same rank-derived scores, same continuation
    # tokens: the memo replays exactly what the walk would have re-ranked.
    assert warm_pages == cold_pages
    assert len(cold_pages) == 10

    # Cold: every request re-ranks the match set (one window fetch each).
    assert cold_passes == 10
    # Warm: the first request fills the window, the rest replay its chunks.
    assert warm_passes == 1
    print(
        f"\n10-page walk: cold={cold_passes} rank passes/"
        f"{cold_elapsed * 1000:.1f} ms cpu, "
        f"warm={warm_passes} rank pass/{warm_elapsed * 1000:.1f} ms cpu"
    )


def test_chunk_memo_is_scoped_by_readable_set(corpus):
    db, indexer = corpus

    _walk(db, indexer, cache_ttl=2.0, pages=1)
    # Same user and query, but a different readable-conversation set: the
    # memo key carries the authz scope, so this request must re-rank.
    _other_pages, other_passes, _ = _walk(
        db, indexer, cache_ttl=2.0, pages=1, conversations=(1, 2)
    )
    assert other_passes == 1


def test_chunk_memo_is_dropped_by_explicit_invalidation(corpus):
    db, indexer = corpus

    manager = _Manager(indexer, cache_ttl=2.0)
    first = manager.search_messages_page(
        user_id=1, query="needle pinned:true", limit=25
    )
    assert first.next_cursor

    db.reset_counter()
    manager.search_messages_page(
        user_id=1, query="needle pinned:true", limit=25, cursor=first.next_cursor
    )
    assert db.match_calls == 0  # served from the memo

    manager.clear_cache()
    db.reset_counter()
    manager.search_messages_page(
        user_id=1, query="needle pinned:true", limit=25, cursor=first.next_cursor
    )
    assert db.match_calls == 1  # invalidated: one fresh rank pass
