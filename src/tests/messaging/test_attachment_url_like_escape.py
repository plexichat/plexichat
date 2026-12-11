"""Regression: attachment URL resolution must not treat stored filenames
as LIKE patterns.

``_reject_locked_media_reference`` resolves a URL-only attachment reference
with ``? LIKE '%' || filename``. The stored filename forms the LIKE pattern,
so filename metacharacters act as wildcards: a file named ``a_b.png``
matches a URL ending in ``axb.png`` (``_`` is a single-character wildcard)
and a legacy name containing ``%`` matches arbitrary middles. Such a URL
wrongly canonicalises onto the other file (wrong ``file_id`` metadata) or
onto a deletion tombstone, raising for an unrelated file.

These tests run the real SQL against SQLite so the assertion is about
actual LIKE semantics.
"""

import sqlite3

import pytest

from src.core.messaging.repositories.attachment import AttachmentRepository

pytestmark = [pytest.mark.unit, pytest.mark.messaging]


class _SqliteDB:
    """Minimal Database-shaped adapter over a real ``sqlite3`` connection."""

    type = "sqlite"

    def __init__(self) -> None:
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(
            "CREATE TABLE media_files ("
            "  id INTEGER PRIMARY KEY, filename TEXT NOT NULL,"
            "  deleted INTEGER NOT NULL DEFAULT 0);"
            "CREATE TABLE media_file_deletion_tombstones ("
            "  media_file_id INTEGER PRIMARY KEY, filename TEXT);"
            "CREATE TABLE media_file_deletion_locks ("
            "  media_file_id INTEGER PRIMARY KEY);"
        )

    def table_exists(self, name):
        row = self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
            (name,),
        ).fetchone()
        return row is not None

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, tuple(params)).fetchone()
        return dict(row) if row is not None else None

    def fetch_all(self, sql, params=()):
        return [dict(row) for row in self.conn.execute(sql, tuple(params)).fetchall()]

    def add_file(self, file_id, filename, deleted=0):
        self.conn.execute(
            "INSERT INTO media_files (id, filename, deleted) VALUES (?, ?, ?)",
            (file_id, filename, deleted),
        )


def _resolve(db, url):
    return AttachmentRepository(db)._reject_locked_media_reference(
        None, None, "innocent.png", url, None
    )


def test_url_matching_only_via_underscore_wildcard_does_not_resolve():
    db = _SqliteDB()
    db.add_file(5, "a_b.png")
    # ``_`` in the stored filename is a wildcard matching ``x``.
    assert _resolve(db, "https://cdn.example/axb.png") is None


def test_url_ending_in_literal_filename_resolves():
    db = _SqliteDB()
    db.add_file(5, "a_b.png")
    assert _resolve(db, "https://cdn.example/a_b.png") == {"file_id": 5}


def test_url_matching_only_via_percent_wildcard_does_not_resolve():
    db = _SqliteDB()
    db.add_file(6, "a%b.png")
    assert _resolve(db, "https://cdn.example/aXYZb.png") is None
    assert _resolve(db, "https://cdn.example/a%b.png") == {"file_id": 6}


def test_tombstone_matching_only_via_underscore_wildcard_does_not_block():
    db = _SqliteDB()
    db.add_file(9, "a_b.png", deleted=1)
    db.conn.execute(
        "INSERT INTO media_file_deletion_tombstones (media_file_id, filename)"
        " VALUES (?, ?)",
        (9, "a_b.png"),
    )
    # Before the fix the wildcard match pulled the tombstoned id in as a
    # candidate and the deleted-row check raised ``ValueError``.
    assert _resolve(db, "https://cdn.example/axb.png") is None
