"""Batched Postgres message indexing must persist every row with fewer writes.

``index_messages_batch`` used to call ``index_message`` once per document,
paying a statement + commit per row. The batched path must write the same rows
through one bounded ``upsert_many`` per chunk. These tests assert the rows that
actually land in the table (counts and field values), plus the write count.
"""

import sqlite3

import pytest

from src.core.search.indexer.postgres import PostgresIndexer
from src.core.search.models import IndexedMessage

pytestmark = [pytest.mark.unit, pytest.mark.search]


class _RowDB:
    """DB double backed by sqlite so persisted rows can be asserted."""

    def __init__(self, fail_upsert_many=False):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.execute(
            "CREATE TABLE search_messages ("
            "message_id INTEGER PRIMARY KEY, content TEXT, author_id INTEGER, "
            "author_username TEXT, conversation_id INTEGER, server_id INTEGER, "
            "channel_id INTEGER, created_at INTEGER, has_attachments INTEGER, "
            "has_embeds INTEGER, has_links INTEGER, mentions TEXT, "
            "is_pinned INTEGER, attachment_types TEXT)"
        )
        self.conn.commit()
        self.upserts = []
        self.upsert_manies = []
        self.fail_upsert_many = fail_upsert_many

    def execute(self, sql, params=None, auto_commit=True):
        return self.conn.execute(sql, params or ())

    def upsert(self, table, columns, values, conflict, updates=None):
        self.upserts.append(values)
        self._write(table, columns, values)

    def upsert_many(
        self, table, columns, values_list, conflict, updates=None, auto_commit=True
    ):
        self.upsert_manies.append(list(values_list))
        if self.fail_upsert_many:
            raise RuntimeError("simulated batched-write failure")
        for values in values_list:
            self._write(table, columns, values)

    def _write(self, table, columns, values):
        cols = ", ".join(columns)
        marks = ", ".join("?" for _ in columns)
        self.conn.execute(
            f"INSERT OR REPLACE INTO {table} ({cols}) VALUES ({marks})", values
        )
        self.conn.commit()

    def rows(self):
        return self.conn.execute(
            "SELECT message_id, content, author_id, mentions "
            "FROM search_messages ORDER BY message_id"
        ).fetchall()


def _msg(mid, content, **extra):
    fields = dict(message_id=mid, content=content, author_id=42, conversation_id=7)
    fields.update(extra)
    return IndexedMessage(**fields)


def _indexer(db=None, batch_size=100):
    db = db or _RowDB()
    indexer = PostgresIndexer(db)
    indexer._initialized = True  # skip DDL; this suite tests writes only
    indexer.config.batch_size = batch_size
    return indexer, db


def test_batch_persists_every_row_with_one_write():
    indexer, db = _indexer()
    messages = [_msg(i, f"batchrow{i}") for i in range(1, 6)]

    assert indexer.index_messages_batch(messages) == 5
    assert len(db.upserts) == 0
    assert len(db.upsert_manies) == 1
    assert len(db.rows()) == 5
    for row in db.rows():
        assert row["content"] == f"batchrow{row['message_id']}"
        assert row["author_id"] == 42
        assert row["mentions"] == "[]"


def test_batch_chunk_size_still_persists_every_row():
    indexer, db = _indexer(batch_size=2)
    messages = [_msg(i, f"chunkrow{i}") for i in range(1, 6)]

    assert indexer.index_messages_batch(messages) == 5
    assert len(db.upsert_manies) == 3
    assert len(db.upsert_manies[0]) == 2
    assert len(db.upsert_manies[1]) == 2
    assert len(db.upsert_manies[2]) == 1
    assert len(db.rows()) == 5


def test_duplicate_ids_keep_last_content():
    indexer, db = _indexer()
    batch = [_msg(1, "firstcontent"), _msg(1, "lastcontent"), _msg(2, "othercontent")]

    assert indexer.index_messages_batch(batch) == 3
    rows = {row["message_id"]: row for row in db.rows()}
    assert len(rows) == 2
    assert rows[1]["content"] == "lastcontent"
    assert rows[2]["content"] == "othercontent"


def test_empty_batch_writes_nothing():
    indexer, db = _indexer()
    assert indexer.index_messages_batch([]) == 0
    assert len(db.upsert_manies) == 0
    assert len(db.upserts) == 0
    assert len(db.rows()) == 0


def test_batched_write_failure_falls_back_and_persists_rows():
    db = _RowDB(fail_upsert_many=True)
    indexer, db = _indexer(db)
    messages = [_msg(i, f"fallbackrow{i}") for i in range(1, 5)]

    assert indexer.index_messages_batch(messages) == 4
    assert len(db.upsert_manies) == 1
    assert len(db.upserts) == 4
    assert len(db.rows()) == 4
