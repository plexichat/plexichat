"""Regression: Postgres index_messages_batch must bulk-upsert, not per row.

The Postgres backend used to call ``index_message`` once per message, paying a
full upsert round trip (statement + commit) for every document during reindex.
The other indexers already batch their writes (SQLite ``execute_many``,
Elasticsearch ``_bulk``, Meilisearch one POST). This suite pins the batched
write shape, its chunk bound, idempotent values and fallback behaviour, so a
regression back to per-row writes fails loudly.
"""

import pytest

from src.core.search.indexer.postgres import (
    PostgresIndexer,
    _MESSAGE_UPSERT_COLUMNS,
)
from src.core.search.models import IndexedMessage

pytestmark = [pytest.mark.unit, pytest.mark.search]


class _RecordingDB:
    """Minimal DB double recording single and batched upserts."""

    def __init__(self, fail_upsert_many=False):
        self.upserts = []
        self.upsert_manies = []
        self.fail_upsert_many = fail_upsert_many

    def execute(self, query, params=None):
        return None

    def upsert(self, table, columns, values, conflict, updates=None):
        self.upserts.append((table, columns, values, conflict))

    def upsert_many(
        self,
        table,
        columns,
        values_list,
        conflict,
        updates=None,
        auto_commit=True,
    ):
        self.upsert_manies.append((table, columns, list(values_list), conflict))
        if self.fail_upsert_many:
            raise RuntimeError("simulated batched-write failure")


def _message(message_id, content, **overrides):
    base = dict(
        message_id=message_id,
        content=content,
        author_id=42,
        conversation_id=7,
    )
    base.update(overrides)
    return IndexedMessage(**base)


def _indexer(db=None, batch_size=100):
    db = db or _RecordingDB()
    indexer = PostgresIndexer(db)
    indexer._initialized = True  # skip DDL setup; this suite tests writes only
    indexer.config.batch_size = batch_size
    return indexer, db


def test_batch_uses_bulk_upsert_and_no_per_row_round_trips():
    indexer, db = _indexer()
    messages = [_message(i, f"batchword{i}") for i in range(1, 6)]

    assert indexer.index_messages_batch(messages) == 5
    assert db.upserts == []
    assert len(db.upsert_manies) == 1
    table, columns, rows, conflict = db.upsert_manies[0]
    assert table == "search_messages"
    assert columns == _MESSAGE_UPSERT_COLUMNS
    assert conflict == ["message_id"]
    assert [row[0] for row in rows] == list(range(1, 6))


def test_batch_is_bounded_by_configured_chunk_size():
    indexer, db = _indexer(batch_size=2)
    messages = [_message(i, f"chunkword{i}") for i in range(1, 6)]

    assert indexer.index_messages_batch(messages) == 5
    assert db.upserts == []
    assert len(db.upsert_manies) == 3
    assert [len(rows) for _t, _c, rows, _k in db.upsert_manies] == [2, 2, 1]


def test_batch_deduplicates_ids_keeping_last_document():
    indexer, db = _indexer()
    batch = [_message(1, "firstdocument"), _message(1, "lastdocument")]

    assert indexer.index_messages_batch(batch) == len(batch)
    assert len(db.upsert_manies) == 1
    rows = db.upsert_manies[0][2]
    assert len(rows) == 1
    content_index = _MESSAGE_UPSERT_COLUMNS.index("content")
    assert rows[0][content_index] == "lastdocument"


def test_batch_values_match_single_row_path():
    indexer, db = _indexer()
    common = dict(
        author_username="author_42",
        server_id=99,
        channel_id=7,
        created_at=1699999999000,
        has_attachments=True,
        attachment_types=["image", "file"],
        has_embeds=True,
        has_links=False,
        mentions=[101, 102],
        is_pinned=True,
    )
    single = _message(11, "samecontent", **common)
    batched = _message(12, "samecontent", **common)

    assert indexer.index_message(single) is True
    assert indexer.index_messages_batch([batched]) == 1

    assert len(db.upserts) == 1
    single_values = db.upserts[0][2]
    assert len(db.upsert_manies) == 1
    batch_values = db.upsert_manies[0][2][0]
    # Only the primary key differs; every converted field is identical.
    assert single_values[1:] == batch_values[1:]
    assert single_values[0] == 11 and batch_values[0] == 12


def test_empty_batch_is_a_noop():
    indexer, db = _indexer()
    assert indexer.index_messages_batch([]) == 0
    assert db.upserts == []
    assert db.upsert_manies == []


def test_batch_falls_back_to_per_row_on_backend_error():
    db = _RecordingDB(fail_upsert_many=True)
    indexer, db = _indexer(db)
    messages = [_message(i, f"fallbackword{i}") for i in range(1, 5)]

    assert indexer.index_messages_batch(messages) == 4
    assert len(db.upsert_manies) == 1  # attempted, then abandoned
    assert len(db.upserts) == 4
