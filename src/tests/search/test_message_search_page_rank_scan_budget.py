"""Rank-pass budget for the paged message-search walk.

Each backend page of a message search re-runs the whole ranked FTS query from
the start, and ranking the full match set is by far the dominant cost of a
search over a large index. When post-filters (structured query filters, exact
phrases, mentions/attachment/timestamp parameters) drop rows, the manager used
to walk up to ten 50-row backend pages per request -- ten rank passes over the
same match set.

The manager now fetches the whole bounded scan window in one backend call when
the backend can name an intermediate offset cursor, and replays it in the exact
page-sized chunks the walk used to request. These tests pin, against a real
SQLite FTS5 corpus:

* one FTS rank pass per request instead of one per backend page;
* byte-for-byte parity of results and ``next_cursor`` with the page walk;
* the page walk is kept for keyset backends (no synthesizable cursor).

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

    def __init__(self, indexer):
        self._indexer = indexer
        self._config = {"result_limit": 100, "result_cache_ttl_seconds": 0}
        self._query_parser = QueryParser()
        self._filter_processor = FilterProcessor()
        self._ranking_engine = RankingEngine()
        self._check_rate_limit = lambda user_id: None
        self._get_accessible_conversations = lambda *a, **k: [1]
        self._verify_results_visible = lambda uid, rows, cache=None: rows
        self._get_timestamp = lambda: 0

    def _enrich_message_results(self, results, user_id):
        return results


def _seed(conn, count, selective_every):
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
        # The post-filter column (is_pinned) does not change the content, so
        # pinned hits stay uniformly interleaved through the rank order.
        content = "needle " + " ".join(["corpus"] * ((i * 7919) % 23))
        pinned = "1" if i % selective_every == 0 else "0"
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
    _seed(conn, count=5000, selective_every=50)  # 2% of hits pass pinned:true

    def make_indexer(keyset=False):
        indexer = SQLiteFTS5Indexer(db)
        indexer.initialize()
        if keyset:
            # A keyset backend names the last returned row, not an offset, so
            # it cannot synthesize an intermediate boundary cursor.
            indexer.page_cursor_after = lambda *a, **k: None
        return indexer

    yield db, make_indexer
    conn.close()


def _run(db, indexer, query, limit):
    db.reset_counter()
    started = time.process_time()
    page = _Manager(indexer).search_messages_page(user_id=1, query=query, limit=limit)
    elapsed = time.process_time() - started
    return page, db.match_calls, elapsed


@pytest.mark.parametrize(
    "query,limit,expect_scan_cap",
    [
        # Very selective filter: the walk scans the whole 500-row budget.
        ("needle pinned:true", 25, True),
        # Filter passes often enough that the request fills mid-window; the
        # synthesized boundary cursor must match the walk's cursor exactly.
        ("needle pinned:true", 5, False),
        # No post-filter can drop rows in a page that is already full.
        ("needle", 25, False),
    ],
)
def test_window_fetch_matches_page_walk_with_one_rank_pass(
    corpus, query, limit, expect_scan_cap
):
    db, make_indexer = corpus

    legacy_page, legacy_passes, legacy_elapsed = _run(
        db, make_indexer(keyset=True), query, limit
    )
    window_page, window_passes, window_elapsed = _run(db, make_indexer(), query, limit)

    # Same rows, same order, same continuation token.
    assert [r.id for r in window_page.results] == [r.id for r in legacy_page.results]
    assert window_page.next_cursor == legacy_page.next_cursor

    # Before/after: the walk pays one rank pass per backend page; the window
    # pays exactly one.
    if expect_scan_cap:
        assert legacy_passes == 10
    elif query == "needle":
        assert legacy_passes == 1
    else:
        assert 1 < legacy_passes <= 10
    assert window_passes == 1
    print(
        f"\n{query!r} limit={limit}: "
        f"legacy={legacy_passes} rank passes/{legacy_elapsed * 1000:.1f} ms cpu, "
        f"window={window_passes} rank pass/{window_elapsed * 1000:.1f} ms cpu"
    )


def test_window_cursor_is_the_walk_cursor_for_every_page(corpus):
    """Walk page by page in both modes and compare every page and cursor."""
    db, make_indexer = corpus
    legacy_indexer, window_indexer = make_indexer(keyset=True), make_indexer()
    legacy_manager, window_manager = _Manager(legacy_indexer), _Manager(window_indexer)

    legacy_cursor = window_cursor = None
    pages = 0
    while True:
        db.reset_counter()
        legacy_page = legacy_manager.search_messages_page(
            user_id=1, query="needle pinned:true", limit=5, cursor=legacy_cursor
        )
        legacy_cursor = legacy_page.next_cursor
        db.reset_counter()
        window_page = window_manager.search_messages_page(
            user_id=1, query="needle pinned:true", limit=5, cursor=window_cursor
        )
        window_cursor = window_page.next_cursor
        assert [r.id for r in window_page.results] == [
            r.id for r in legacy_page.results
        ]
        assert window_cursor == legacy_cursor
        pages += 1
        if not legacy_cursor or pages > 100:
            break

    assert pages > 1  # the walk really paged
    assert not legacy_cursor
