"""Regression: media reference lookups must treat names as literals, not LIKE patterns.

Media filenames are attacker-influenced. Upload sanitisation rewrites every
character outside ``[A-Za-z0-9._-]`` to ``_``, so a client can submit a name
made of wildcards (``a_b.png`` matches ``axb.png``). The reference lookups in
``src/core/media`` interpolated such a name into a ``LIKE`` pattern without
escaping it, which made:

* ``can_delete_file_permanently`` see phantom references and defer the
  deletion of an unreferenced file forever; and
* ``_handle_infected_file`` soft-delete unrelated attachments whose stored URL
  matched the wildcard pattern when a scanned file was quarantined.

The queries are run here against a real SQLite engine (a thin adapter over
``sqlite3``) so the assertion is about actual ``LIKE`` semantics, not about a
mock's idea of them. A literal-matching attachment is included in the
quarantine test to prove the code path ran to completion instead of failing
early and passing vacuously.
"""

import sqlite3

from src.core.media._like import escape_like, like_contains, like_suffix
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


def _insert_attachment(connection, att_id: int, message_id: int, url: str) -> None:
    connection.execute(
        "INSERT INTO msg_attachments (id, message_id, filename, content_type,"
        " size, url, created_at, metadata, deleted) VALUES (?, ?, 'stored.png',"
        " 'image/png', 1, ?, 0, NULL, 0)",
        (att_id, message_id, url),
    )


def test_escape_like_neutralises_wildcards_and_escape_char():
    assert escape_like("a_b%c\\d") == "a\\_b\\%c\\\\d"
    assert like_suffix("a_b.png") == "%a\\_b.png"
    assert like_contains("x%y") == "%x\\%y%"


def test_can_delete_is_not_pinned_by_a_wildcard_reference():
    connection = _connection()
    try:
        _insert_media_file(connection, 5, "a_b.png")
        # Matches only because ``_`` is a single-character LIKE wildcard.
        _insert_attachment(connection, 1, 100, "/media/axb.png")

        assert _manager(connection).can_delete_file_permanently(5) is True
    finally:
        connection.close()


def test_quarantine_keeps_attachments_matched_only_by_like_wildcards():
    connection = _connection()
    try:
        _insert_media_file(connection, 5, "a_b.png")
        _insert_attachment(connection, 1, 100, "/media/axb.png")  # wildcard-only
        _insert_attachment(connection, 2, 200, "/media/a_b.png")  # literal match

        manager = _manager(connection)
        broadcasts = []
        manager._broadcast_scan_infected = lambda ids, channel_id=None: (  # type: ignore[method-assign]
            broadcasts.append(sorted(ids))
        )

        manager._handle_infected_file(5, 7, None)

        rows = {
            int(row["id"]): int(row["deleted"])
            for row in connection.execute("SELECT id, deleted FROM msg_attachments")
        }
        # The wildcard-only attachment belongs to a different stored object and
        # must survive; the genuinely matching one is removed as before.
        assert rows == {1: 0, 2: 1}
        assert broadcasts == [[200]]
    finally:
        connection.close()
