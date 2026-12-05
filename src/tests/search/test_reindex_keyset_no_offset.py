"""Reindex must seek by id, not walk a shrinking OFFSET candidate set.

``reindex_all`` paged with ``LIMIT ? OFFSET ?`` while its incremental WHERE
filters on ``search_message_index`` rows that the SAME loop marks clean. After
page 1 indexes its rows they drop out of the candidate set, so ``OFFSET 2``
skips rows 3-4 instead of re-reading them: those messages never get reindexed
and stay stale in the search backend. OFFSET also walks and discards every
earlier row on each page (O(n^2) for a full rebuild). Seeking by ``m.id``
visits every candidate exactly once.
"""

import sqlite3

import pytest

from src.core.search.manager.message_indexing import MessageIndexingMixin

pytestmark = [pytest.mark.unit, pytest.mark.search]


class _SqliteDB:
    """Minimal DB double backed by a real in-memory sqlite store."""

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = None
        self.conn.executescript(
            """
            CREATE TABLE msg_messages (
                id INTEGER PRIMARY KEY, content TEXT, content_encrypted TEXT,
                author_id INTEGER, conversation_id INTEGER,
                created_at INTEGER, updated_at INTEGER, deleted INTEGER DEFAULT 0);
            CREATE TABLE auth_users (id INTEGER PRIMARY KEY, username TEXT);
            CREATE TABLE srv_channels (
                id INTEGER PRIMARY KEY, conversation_id INTEGER, server_id INTEGER);
            CREATE TABLE search_message_index (
                message_id INTEGER PRIMARY KEY, conversation_id INTEGER,
                server_id INTEGER, channel_id INTEGER, author_id INTEGER,
                indexed_at INTEGER, updated_at INTEGER, source_updated_at INTEGER);
            """
        )
        self.selects = []

    def fetch_all(self, sql, params=()):
        self.selects.append(sql)
        cur = self.conn.execute(sql, params)
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, row)) for row in cur.fetchall()]

    def execute(self, sql, params=(), auto_commit=True):
        self.conn.execute(sql, params)

    def execute_many(self, sql, params_list, auto_commit=True):
        self.conn.executemany(sql, params_list)

    def upsert_many(self, table, columns, rows, conflict_keys, update_columns):
        cols = ", ".join(columns)
        ph = ", ".join("?" for _ in columns)
        updates = ", ".join(f"{c}=excluded.{c}" for c in update_columns)
        sql = (
            f"INSERT INTO {table} ({cols}) VALUES ({ph}) "
            f"ON CONFLICT({', '.join(conflict_keys)}) DO UPDATE SET {updates}"
        )
        self.conn.executemany(sql, rows)


class _SpyIndexer:
    def __init__(self):
        self.indexed = []

    def index_messages_batch(self, batch):
        self.indexed.extend(i.message_id for i in batch)

    def remove_message(self, mid):
        return True


class _Mgr(MessageIndexingMixin):
    def __init__(self, db, indexer):
        self._db = db
        self._indexer = indexer
        self._config = {"batch_size": 100}

    def _get_timestamp(self):
        return 5000

    def _invalidate_message_result_caches(self):
        pass


def _seed(db, n=7):
    for i in range(1, n + 1):
        db.conn.execute(
            "INSERT INTO msg_messages "
            "(id, content, content_encrypted, author_id, conversation_id, "
            " created_at, updated_at, deleted) VALUES (?, ?, NULL, ?, ?, ?, ?, 0)",
            (i, f"word{i}", 10, 100, 1000, 100 + i),
        )
    db.conn.commit()


def test_reindex_visits_every_dirty_row_with_shrinking_candidate_set():
    db, idx = _SqliteDB(), _SpyIndexer()
    _seed(db, 7)
    mgr = _Mgr(db, idx)

    assert mgr.reindex_all(page_size=2) == 7
    # Every dirty row was indexed exactly once -- OFFSET skipped 3, 4 and 7.
    assert idx.indexed == [1, 2, 3, 4, 5, 6, 7]


def test_reindex_page_sql_seeks_by_id_without_offset():
    db, idx = _SqliteDB(), _SpyIndexer()
    _seed(db, 5)
    mgr = _Mgr(db, idx)
    mgr.reindex_all(page_size=2)

    page_sql = [s for s in db.selects if "FROM msg_messages m" in s]
    assert len(page_sql) >= 2
    for sql in page_sql:
        upper = sql.upper()
        assert "OFFSET" not in upper
        assert "M.ID > ?" in upper
        assert "ORDER BY M.ID ASC" in upper


def test_reindex_force_mode_also_seeks_by_id():
    db, idx = _SqliteDB(), _SpyIndexer()
    _seed(db, 4)
    mgr = _Mgr(db, idx)

    assert mgr.reindex_all(force=True, page_size=2) == 4
    assert idx.indexed == [1, 2, 3, 4]
    for sql in db.selects:
        if "FROM msg_messages m" in sql:
            assert "OFFSET" not in sql.upper()
