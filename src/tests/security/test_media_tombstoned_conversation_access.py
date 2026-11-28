"""Tombstoned conversations must not keep granting attachment downloads.

Deleting a channel flips ``msg_conversations.deleted`` but deliberately leaves
the sharing message and its attachment rows live. ``check_file_access`` step 2
still finds that reference, and ``_conversation_channel_view_granted`` used to
treat a conversation it could not resolve as a genuine DM: a former channel
member whose ``is_participant`` stays true through server membership kept a
private-file download grant with no live ``channels.view`` grant at all. The
gate now probes ``conversation_exists`` and fails closed for a tombstone.
"""

from __future__ import annotations

import sqlite3
import types

import pytest

from src.core.media.manager import MediaManager

pytestmark = [pytest.mark.unit, pytest.mark.security]

UPLOADER_ID = 101
VIEWER_ID = 202
CONV_ID = 20
FILENAME = "tombstoned_private.png"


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


def _manager(*, conv_exists=True, conv_exists_raises=False, conversation=None):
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
    conn.execute(
        "INSERT INTO media_files VALUES (?, ?, ?, ?, ?)",
        (1, FILENAME, UPLOADER_ID, None, 0),
    )
    # The sharing message and attachment are still live; only the conversation
    # behind the channel was tombstoned.
    conn.execute(
        "INSERT INTO msg_messages VALUES (?, ?, ?, ?, ?)",
        (10, CONV_ID, UPLOADER_ID, 0, "still-live message"),
    )
    conn.execute(
        "INSERT INTO msg_attachments VALUES (?, ?, ?, ?, ?, ?, ?)",
        (100, 10, None, FILENAME, "/media/" + FILENAME, "", 0),
    )
    conn.commit()

    def _exists(cid):
        if conv_exists_raises:
            raise RuntimeError("db down")
        return conv_exists

    messaging = types.SimpleNamespace(
        # Server membership keeps participation true after the channel died.
        is_participant=lambda cid, uid: uid == VIEWER_ID,
        conversation_exists=_exists,
        get_conversation=lambda cid, uid: conversation,
    )
    manager = object.__new__(MediaManager)
    manager._db = _DB(conn)
    manager._messaging = messaging
    manager._config = {}
    return manager


def _wire(monkeypatch, manager):
    import src.api as api

    # The backing channel is gone too: no reverse alias, no channel row.
    servers = types.SimpleNamespace(
        get_channel_by_conversation=lambda cid: None,
        channel_exists=lambda cid: False,
    )
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    return manager


def test_tombstoned_conversation_denies_live_attachment(monkeypatch):
    manager = _wire(monkeypatch, _manager(conv_exists=False, conversation=None))
    assert manager.check_file_access(FILENAME, VIEWER_ID) is False


def test_live_dm_still_grants_attachment(monkeypatch):
    conv = types.SimpleNamespace(metadata={})
    manager = _wire(monkeypatch, _manager(conv_exists=True, conversation=conv))
    assert manager.check_file_access(FILENAME, VIEWER_ID) is True


def test_failed_liveness_probe_fails_closed(monkeypatch):
    manager = _wire(
        monkeypatch, _manager(conv_exists_raises=True, conversation=None)
    )
    assert manager.check_file_access(FILENAME, VIEWER_ID) is False
