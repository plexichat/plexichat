"""A chunked upload must not be completed from under-length chunks.

Both write paths used to reject only chunks *larger* than the expected
length. A client could send a single byte for every chunk index, still reach
``uploaded_chunks == total_chunks``, and get the session marked COMPLETED.
Completion then read the whole pre-allocated temp file, so every byte the
client never sent was accepted as zero padding -- a partial upload accepted
as a complete file. Every chunk now has to carry its exact expected length.
"""

import io
import sqlite3

import pytest

from src.core.media.chunked import ChunkedUploadManager, create_tables

pytestmark = pytest.mark.unit


class _SqliteDB:
    """A real SQLite adapter so progress/status updates are genuinely applied."""

    type = "sqlite"

    def __init__(self):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        create_tables(self.conn)

    def execute(self, sql, params=()):
        return self.conn.execute(sql, params)

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def fetch_all(self, sql, params=()):
        return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def execute_many(self, sql, params=()):
        return self.conn.executemany(sql, params)


@pytest.fixture
def db():
    return _SqliteDB()


@pytest.fixture
def manager(db, tmp_path):
    mgr = ChunkedUploadManager(db)
    mgr._config["chunk_size"] = 1024
    mgr._temp_dir = str(tmp_path / "chunked_uploads")
    import os

    os.makedirs(mgr._temp_dir, exist_ok=True)
    return mgr


def _session(manager, chunks=2):
    session = manager.create_session(
        user_id=1,
        filename="partial.bin",
        content_type="application/octet-stream",
        total_size=chunks * manager._config["chunk_size"],
    )
    assert session is not None
    return session


def test_under_length_chunk_is_rejected_and_not_recorded(manager, db):
    session = _session(manager)

    result = manager.upload_chunk(session.id, 1, 0, b"X")

    assert result.success is False
    assert result.is_complete is False
    row = db.fetch_one(
        "SELECT status, uploaded_chunks, uploaded_bytes FROM media_upload_sessions "
        "WHERE id = ?",
        (session.id,),
    )
    assert row["status"] == "pending"
    assert row["uploaded_chunks"] == 0
    assert row["uploaded_bytes"] == 0


def test_all_under_length_chunks_never_complete(manager, db):
    session = _session(manager)

    first = manager.upload_chunk(session.id, 1, 0, b"A")
    second = manager.upload_chunk(session.id, 1, 1, b"B")

    assert first.is_complete is False
    assert second.is_complete is False
    assert manager.complete_session_stream(session.id, 1) is None
    row = db.fetch_one(
        "SELECT status FROM media_upload_sessions WHERE id = ?", (session.id,)
    )
    assert row["status"] == "pending"


def test_under_length_stream_is_rejected(manager, db):
    session = _session(manager)

    result = manager.upload_chunk_stream(session.id, 1, 0, io.BytesIO(b"short"))

    assert result.success is False
    assert result.is_complete is False
    row = db.fetch_one(
        "SELECT uploaded_chunks, uploaded_bytes FROM media_upload_sessions "
        "WHERE id = ?",
        (session.id,),
    )
    assert row["uploaded_chunks"] == 0
    assert row["uploaded_bytes"] == 0


def test_full_length_chunks_still_complete(manager):
    session = _session(manager)
    expected = manager._config["chunk_size"]

    first = manager.upload_chunk(session.id, 1, 0, b"A" * expected)
    second = manager.upload_chunk(session.id, 1, 1, b"B" * expected)

    assert first.success is True
    assert first.is_complete is False
    assert second.success is True
    assert second.is_complete is True
    assert manager.complete_session_stream(session.id, 1) is not None
