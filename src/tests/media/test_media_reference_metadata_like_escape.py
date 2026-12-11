"""Regression: media reference metadata lookups must not treat the literal
``_`` in the ``media_file_id`` / ``file_id`` metadata keys as LIKE wildcards.

``can_delete_file_permanently`` and ``check_file_access`` in
``src/core/media/_files.py`` match attachment metadata with patterns such as
``%"media_file_id": 5%``. Without escaping and an explicit ``ESCAPE`` clause,
the underscores in the key names are single-character wildcards, so metadata
like ``{"mediaXfile_id": 5}`` (a key that is NOT the canonical reference key)
counts as a reference to file 5: it pins the file against permanent deletion
and can confer file access through the metadata branch of the access check.

The queries run here against a real SQLite engine so the assertion is about
actual LIKE semantics. A literal ``media_file_id`` reference is asserted to
still pin deletion, proving the lookup path ran instead of passing vacuously.
"""

import inspect
import sqlite3

from src.core.media import _files as media_files_module
from src.core.media.manager import MediaManager

_MEDIA_FILE_COLUMNS = """
    id INTEGER PRIMARY KEY,
    filename TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    media_type TEXT NOT NULL,
    storage_backend TEXT NOT NULL,
    storage_path TEXT NOT NULL,
    checksum TEXT,
    uploaded_by INTEGER NOT NULL,
    uploaded_at INTEGER NOT NULL,
    metadata TEXT,
    scan_status TEXT NOT NULL DEFAULT 'pending',
    scan_result TEXT,
    deleted INTEGER NOT NULL DEFAULT 0,
    deleted_at INTEGER
"""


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

    def fetch_one(self, query, params=()):
        return self._connection.execute(query, params).fetchone()

    def fetch_all(self, query, params=()):
        return self._connection.execute(query, params).fetchall()

    def execute(self, query, params=(), auto_commit=True):
        cursor = self._connection.execute(query, params)
        if auto_commit:
            self._connection.commit()
        return cursor


def _connection() -> sqlite3.Connection:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.executescript(
        f"CREATE TABLE media_files ({_MEDIA_FILE_COLUMNS});"
        "CREATE TABLE msg_attachments ("
        "  id INTEGER PRIMARY KEY, message_id INTEGER NOT NULL,"
        "  filename TEXT NOT NULL, content_type TEXT NOT NULL,"
        "  size INTEGER NOT NULL, url TEXT NOT NULL, url_encrypted TEXT,"
        "  created_at INTEGER NOT NULL, metadata TEXT, checksum TEXT,"
        "  deleted INTEGER DEFAULT 0);"
        "CREATE TABLE auth_users (id INTEGER PRIMARY KEY, avatar_url TEXT);"
        "CREATE TABLE srv_servers (id INTEGER PRIMARY KEY, icon_url TEXT,"
        "  deleted INTEGER DEFAULT 0, owner_id INTEGER);"
        "CREATE TABLE stash_items (id INTEGER PRIMARY KEY,"
        "  deleted INTEGER DEFAULT 0, media_object_id TEXT);"
        "CREATE TABLE stash_versions (id INTEGER PRIMARY KEY, item_id INTEGER,"
        "  media_object_id TEXT);"
        "CREATE TABLE artifacts (id INTEGER PRIMARY KEY, payload TEXT);"
        "CREATE TABLE media_file_deletion_tombstones ("
        "  media_file_id INTEGER PRIMARY KEY, filename TEXT,"
        "  requested_by INTEGER, requested_at INTEGER);"
        "CREATE TABLE media_file_deletion_locks ("
        "  media_file_id INTEGER PRIMARY KEY, requested_by INTEGER,"
        "  requested_at INTEGER);"
    )
    return connection


class _StubStorage:
    def get_url(self, path: str) -> str:
        return f"/media/{path}"


def _manager(connection: sqlite3.Connection) -> MediaManager:
    manager = MediaManager.__new__(MediaManager)
    manager._db = _SqliteDB(connection)
    manager._get_timestamp = lambda: 1700000000000  # type: ignore[method-assign]
    manager._invalidate_file_meta = lambda **kwargs: None  # type: ignore[method-assign]
    manager._get_storage_by_backend = lambda backend: _StubStorage()  # type: ignore[method-assign]
    return manager


def _insert_media_file(connection, file_id: int, filename: str) -> None:
    connection.execute(
        "INSERT INTO media_files (id, filename, original_filename, content_type,"
        " size, media_type, storage_backend, storage_path, checksum, uploaded_by,"
        " uploaded_at) VALUES (?, ?, ?, 'image/png', 1, 'image', 'local', ?, NULL, 7, 0)",
        (file_id, filename, filename, f"image/{filename}"),
    )


def _insert_attachment(connection, metadata: str) -> None:
    connection.execute(
        "INSERT INTO msg_attachments (id, message_id, filename, content_type,"
        " size, url, created_at, metadata, deleted) VALUES (1, 100, 'stored.png',"
        " 'image/png', 1, '/media/other.png', 0, ?, 0)",
        (metadata,),
    )


def test_can_delete_not_pinned_by_wildcard_only_metadata_key():
    connection = _connection()
    try:
        _insert_media_file(connection, 5, "a_b.png")
        # ``mediaXfile_id`` is not the canonical key; it matches the
        # ``%"media_file_id": 5%`` pattern only because ``_`` in the pattern
        # is a single-character LIKE wildcard.
        _insert_attachment(connection, '{"mediaXfile_id": 5}')

        assert _manager(connection).can_delete_file_permanently(5) is True
    finally:
        connection.close()


def test_can_delete_still_pinned_by_literal_metadata_key():
    connection = _connection()
    try:
        _insert_media_file(connection, 5, "a_b.png")
        _insert_attachment(connection, '{"media_file_id": 5}')

        assert _manager(connection).can_delete_file_permanently(5) is False
    finally:
        connection.close()


def test_every_metadata_like_in_files_module_declares_an_escape():
    # The access-check branches match the same metadata needles with
    # ``LIKE '%' || ? || '%'``; every one must carry ESCAPE and feed the
    # pattern through ``escape_like`` so the key underscores stay literal.
    source = inspect.getsource(media_files_module)
    assert "metadata LIKE ? ESCAPE" in source
    assert source.count("a.metadata LIKE '%' || ? || '%' ESCAPE") == 12
    assert "escape_like(" in source
