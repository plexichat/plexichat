"""Regression: ``MessageRepository.get_batch_by_ids`` must bound its IN list.

BEFORE: one ``SELECT ... WHERE id IN (?,?,...)`` statement with one bind per
requested id, so a bulk status/reader call forwarding an arbitrary id list
could exceed the SQLite/PostgreSQL bind-parameter ceiling. AFTER: the list is
split into ``_MAX_BULK_CHUNK`` slices, one statement per slice.
"""

import pytest

from src.core.messaging.repositories.message import (
    _MAX_BULK_CHUNK,
    MessageRepository,
)


class _RecordingDB:
    """Capture every statement and its bind count; echo one row per bind."""

    def __init__(self):
        self.fetch_calls = []

    def fetch_all(self, query, params):
        params = tuple(params)
        self.fetch_calls.append((query, params))
        return [{"id": pid} for pid in params]


@pytest.mark.messaging
def test_get_batch_by_ids_chunks_statements_and_binds():
    db = _RecordingDB()
    repo = MessageRepository(db)
    ids = list(range(1, _MAX_BULK_CHUNK * 2 + 2))

    rows = repo.get_batch_by_ids(ids)

    assert [row["id"] for row in rows] == ids
    # 2 full chunks + 1 remainder, never one statement for the whole list.
    assert len(db.fetch_calls) == 3
    bind_counts = [len(params) for _, params in db.fetch_calls]
    assert bind_counts == [_MAX_BULK_CHUNK, _MAX_BULK_CHUNK, 1]
    assert max(bind_counts) <= _MAX_BULK_CHUNK
    for query, params in db.fetch_calls:
        # Each statement's placeholder count matches exactly its binds.
        assert query.count("?") == len(params)


@pytest.mark.messaging
def test_get_batch_by_ids_empty_list_issues_no_statement():
    db = _RecordingDB()
    repo = MessageRepository(db)

    assert repo.get_batch_by_ids([]) == []
    assert db.fetch_calls == []


@pytest.mark.messaging
def test_get_batch_by_ids_deduplicates_before_chunking():
    """A repeated id must not buy a second bind or a second chunk.

    BEFORE: ``[1..N] + [1..N]`` was sliced by position, so the same ids were
    bound twice and (once the repeat crossed the chunk boundary) every row
    came back twice. AFTER: first-appearance dedupe keeps exactly one bind
    per id, so the same request is one statement and one row per id.
    """
    db = _RecordingDB()
    repo = MessageRepository(db)
    unique = list(range(1, _MAX_BULK_CHUNK + 1))

    rows = repo.get_batch_by_ids(unique + unique)

    assert [row["id"] for row in rows] == unique
    assert len(db.fetch_calls) == 1
    assert len(db.fetch_calls[0][1]) == _MAX_BULK_CHUNK


@pytest.mark.messaging
def test_get_batch_by_ids_keeps_first_appearance_order():
    db = _RecordingDB()
    repo = MessageRepository(db)

    repo.get_batch_by_ids([3, 1, 3, 2, 1])

    assert db.fetch_calls[0][1] == (3, 1, 2)
