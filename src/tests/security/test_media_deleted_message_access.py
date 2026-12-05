"""Deleted messages must not keep granting media access to their attachments.

``check_file_access`` grants a conversation participant access to a private
file when the file is referenced by a message the uploader authored. Message
soft-delete blanks the message body but deliberately leaves its attachment
rows in place, so the access-query must also require the message itself to be
live. Without that predicate a participant can keep downloading a file after
the sharing message was deleted (CWE-639).
"""

from __future__ import annotations

import sqlite3
import types

from src.core.media.manager import MediaManager


class _DB:
    """Minimal adapter exposing the fetch helpers used by check_file_access."""

    def __init__(self, conn: sqlite3.Connection):
        self._conn = conn

    def fetch_one(self, sql, params=()):
        cur = self._conn.execute(sql, tuple(params))
        row = cur.fetchone()
        return dict(row) if row is not None else None

    def fetch_all(self, sql, params=()):
        cur = self._conn.execute(sql, tuple(params))
        return [dict(row) for row in cur.fetchall()]

    def execute(self, sql, params=()):
        return self._conn.execute(sql, tuple(params))


def _build_manager(*, message_deleted: int):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE media_files (
            id INTEGER, filename TEXT, uploaded_by INTEGER,
            checksum TEXT, deleted INTEGER
        );
        CREATE TABLE msg_messages (
            id INTEGER, conversation_id INTEGER, author_id INTEGER,
            deleted INTEGER, content TEXT
        );
        CREATE TABLE msg_attachments (
            id INTEGER, message_id INTEGER, checksum TEXT, filename TEXT,
            url TEXT, metadata TEXT, deleted INTEGER
        );
        CREATE TABLE auth_users (id INTEGER, avatar_url TEXT);
        CREATE TABLE srv_servers (
            id INTEGER, icon_url TEXT, owner_id INTEGER, deleted INTEGER
        );
        CREATE TABLE srv_members (user_id INTEGER, server_id INTEGER);
        """
    )
    # A private file owned by the uploader, shared via one message in a DM.
    conn.execute(
        "INSERT INTO media_files VALUES (?, ?, ?, ?, ?)",
        (1, "private.png", 101, "deadbeef", 0),
    )
    conn.execute(
        "INSERT INTO msg_messages VALUES (?, ?, ?, ?, ?)",
        (10, 20, 101, message_deleted, ""),
    )
    conn.execute(
        "INSERT INTO msg_attachments VALUES (?, ?, ?, ?, ?, ?, ?)",
        (100, 10, "deadbeef", "private.png", "/media/private.png", "", 0),
    )
    conn.commit()

    manager = object.__new__(MediaManager)
    manager._db = _DB(conn)
    # A DM: participation + no backing channel means the view gate passes.
    manager._messaging = types.SimpleNamespace(
        is_participant=lambda conv_id, uid: uid == 202,
        get_conversation=lambda conv_id, uid: types.SimpleNamespace(metadata={}),
    )
    manager._config = {}
    return manager


def test_deleted_message_does_not_grant_file_access():
    manager = _build_manager(message_deleted=1)
    assert manager.check_file_access("private.png", 202) is False


def test_live_message_still_grants_file_access():
    manager = _build_manager(message_deleted=0)
    assert manager.check_file_access("private.png", 202) is True
