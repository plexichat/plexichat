"""Regression: media reference-guard triggers must treat filenames literally.

``create_reference_guards`` in ``src/core/media/schema.py`` compares stored
URLs (attachment ``url``, ``avatar_url``, ``icon_url``, artifact ``payload``)
against media filenames with ``LIKE '%' || <filename>`` suffix/contains
matches. Stored filenames are attacker-influenced -- upload sanitisation
preserves ``_`` -- so an unescaped filename becomes a LIKE pattern:
``a_b.png`` matches ``/media/axb.png`` and a legacy ``%`` name matches
arbitrary middles. That made the delete guard refuse to delete an
unreferenced file forever, and made the tombstone guards reject a new
reference to a different, live file merely because its URL resembled the
deleted file's name.

The guards are exercised here against a real SQLite engine so the assertion
is about actual trigger/LIKE semantics, and a literal match is asserted to
still block, proving the guard path ran instead of passing vacuously.
"""

import inspect
import re
import sqlite3

import pytest

import src.core.media.schema as media_schema
from src.core.media.schema import create_reference_guards


class _SqliteDB:
    """Minimal Database-shaped adapter over a real ``sqlite3`` connection."""

    type = "sqlite"

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection

    def table_exists(self, name: str) -> bool:
        row = self._connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)
        ).fetchone()
        return row is not None

    def execute(self, query, params=(), auto_commit=True):
        cursor = self._connection.execute(query, params)
        if auto_commit:
            self._connection.commit()
        return cursor


def _connection() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:", isolation_level=None)
    connection.row_factory = sqlite3.Row
    connection.executescript(
        """
        CREATE TABLE media_files (id INTEGER PRIMARY KEY, filename TEXT NOT NULL,
                                  checksum TEXT, deleted INTEGER DEFAULT 0);
        CREATE TABLE media_file_deletion_locks (media_file_id INTEGER PRIMARY KEY,
                                                  requested_by INTEGER,
                                                  requested_at INTEGER);
        CREATE TABLE media_file_deletion_tombstones (
            media_file_id INTEGER PRIMARY KEY, filename TEXT NOT NULL,
            requested_by INTEGER, requested_at INTEGER);
        CREATE TABLE msg_attachments (id INTEGER PRIMARY KEY, filename TEXT NOT NULL,
                                      url TEXT NOT NULL, metadata TEXT, checksum TEXT,
                                      deleted INTEGER DEFAULT 0);
        CREATE TABLE stash_items (id INTEGER PRIMARY KEY, deleted INTEGER DEFAULT 0,
                                  media_object_id TEXT);
        CREATE TABLE stash_versions (id INTEGER PRIMARY KEY, item_id INTEGER,
                                     media_object_id TEXT);
        CREATE TABLE auth_users (id INTEGER PRIMARY KEY, avatar_url TEXT);
        CREATE TABLE srv_servers (id INTEGER PRIMARY KEY, icon_url TEXT,
                                  deleted INTEGER DEFAULT 0);
        CREATE TABLE artifacts (id INTEGER PRIMARY KEY, payload TEXT);
        """
    )
    create_reference_guards(_SqliteDB(connection))
    return connection


def _insert_media_file(connection, file_id: int, filename: str) -> None:
    connection.execute(
        "INSERT INTO media_files (id, filename, checksum) VALUES (?, ?, NULL)",
        (file_id, filename),
    )


def _insert_attachment(connection, att_id: int, url: str) -> None:
    connection.execute(
        "INSERT INTO msg_attachments (id, filename, url, metadata, checksum, deleted)"
        " VALUES (?, 'stored.png', ?, NULL, NULL, 0)",
        (att_id, url),
    )


@pytest.mark.parametrize(
    ("filename", "wildcard_url", "literal_url"),
    [
        ("a_b.png", "/media/axb.png", "/media/a_b.png"),
        ("a%b.png", "/media/aZZZb.png", "/media/a%b.png"),
    ],
)
def test_delete_guard_ignores_wildcard_only_attachment_url(
    filename, wildcard_url, literal_url
):
    connection = _connection()
    try:
        _insert_media_file(connection, 5, filename)
        _insert_attachment(connection, 1, wildcard_url)

        # Matches the filename only through LIKE wildcards: the file is
        # unreferenced, so permanent deletion must not be pinned forever.
        connection.execute("DELETE FROM media_files WHERE id = 5")
        assert connection.execute("SELECT COUNT(*) FROM media_files").fetchone()[0] == 0
    finally:
        connection.close()

    connection = _connection()
    try:
        _insert_media_file(connection, 5, filename)
        _insert_attachment(connection, 1, literal_url)

        with pytest.raises(sqlite3.IntegrityError, match="still referenced"):
            connection.execute("DELETE FROM media_files WHERE id = 5")
        assert connection.execute("SELECT COUNT(*) FROM media_files").fetchone()[0] == 1
    finally:
        connection.close()


def test_avatar_lock_guard_ignores_wildcard_only_url():
    connection = _connection()
    try:
        _insert_media_file(connection, 5, "a_b.png")
        connection.execute(
            "INSERT INTO media_file_deletion_locks"
            " (media_file_id, requested_by, requested_at) VALUES (5, 1, 0)"
        )

        # ``axb.png`` only resembles the locked file's name through the ``_``
        # wildcard, so referencing it must be accepted...
        connection.execute(
            "INSERT INTO auth_users (id, avatar_url) VALUES (1, '/media/axb.png')"
        )
        # ...while the genuinely locked filename is still rejected.
        with pytest.raises(sqlite3.IntegrityError, match="permanently deleted"):
            connection.execute(
                "INSERT INTO auth_users (id, avatar_url) VALUES (2, '/media/a_b.png')"
            )
    finally:
        connection.close()


def test_no_bare_filename_like_remains_in_any_guard_dialect():
    source = inspect.getsource(media_schema)
    # Every filename pattern side must be SQL-escaped; a bare
    # ``LIKE '%' || f.filename`` (etc.) would reintroduce wildcards. This
    # covers the PostgreSQL PL/pgSQL guards, which cannot run on SQLite.
    assert not re.search(r"LIKE '%' \|\| (?:f|t|OLD)\.filename\b", source)
    assert source.count("ESCAPE") >= 25
