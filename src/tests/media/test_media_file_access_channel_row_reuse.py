"""Media file-access channel view gate must reuse the row it already loaded.

``MediaManager._conversation_channel_view_granted`` legacy path reverse-resolves
the conversation to its backing server channel with
``get_channel_by_conversation`` (a SELECT on ``srv_channels`` returning
``{id, server_id}``), then used to call ``get_channel(cid, user)`` purely as a
membership + ``channels.view`` gate. That helper issues a second point read of
the identical ``srv_channels`` row. The row-accepting ``channel_row_visible``
gate makes the same live decision from the row already in hand, so the second
read is removed without weakening the check.
"""

import pytest

from src.core.media.manager import MediaManager

pytestmark = pytest.mark.unit

CHANNEL_ID = 7001
SERVER_ID = 8001
CONV_ID = 7002
UPLOADER_ID = 99
VIEWER_ID = 42
FILENAME = "private_channel_secret.png"


class _FakeDB:
    def fetch_one(self, sql, params=()):
        if "FROM media_files" in sql:
            return {"id": 1, "uploaded_by": UPLOADER_ID, "checksum": None}
        if "FROM auth_users" in sql or "FROM srv_servers" in sql:
            return {"count": 0}
        return None

    def fetch_all(self, sql, params=()):
        if "FROM msg_messages" in sql:
            return [{"conversation_id": CONV_ID}]
        return []


class _Messaging:
    def is_participant(self, conversation_id, user_id):
        return True


class _Servers:
    """Servers module whose reverse lookup yields a full srv_channels row."""

    def __init__(self, *, visible=True, expose_row_gate=True):
        self._visible = visible
        self.channel_reads = []
        self.get_channel_calls = []
        self.row_gate_calls = []
        if expose_row_gate:

            def channel_row_visible(channel_row, user_id):
                self.row_gate_calls.append((dict(channel_row), int(user_id)))
                return self._visible

            self.channel_row_visible = channel_row_visible

    def get_channel_by_conversation(self, conversation_id):
        # SELECT id, server_id FROM srv_channels ... -> one row read.
        self.channel_reads.append("by_conversation")
        return {"id": CHANNEL_ID, "server_id": SERVER_ID}

    def get_channel(self, channel_id, user_id):
        # Real get_channel re-reads the same srv_channels row.
        self.channel_reads.append("by_id")
        self.get_channel_calls.append((int(channel_id), int(user_id)))
        return object() if self._visible else None


def _manager():
    manager = MediaManager.__new__(MediaManager)
    manager._db = _FakeDB()
    manager._messaging = _Messaging()
    manager._config = {}
    return manager


def _call(monkeypatch, servers):
    import src.api as api

    monkeypatch.setattr(api, "get_servers", lambda: servers)
    return _manager().check_file_access(FILENAME, VIEWER_ID)


def test_media_access_gate_reuses_loaded_channel_row(monkeypatch):
    servers = _Servers(visible=True)

    assert _call(monkeypatch, servers) is True

    # Only the reverse lookup reads srv_channels; the gate must not re-read it.
    assert servers.channel_reads == ["by_conversation"], servers.channel_reads
    assert servers.get_channel_calls == []
    assert servers.row_gate_calls == [
        ({"id": CHANNEL_ID, "server_id": SERVER_ID}, VIEWER_ID)
    ]


def test_media_access_gate_denied_without_refetch(monkeypatch):
    servers = _Servers(visible=False)

    assert _call(monkeypatch, servers) is False

    assert servers.channel_reads == ["by_conversation"], servers.channel_reads
    assert servers.get_channel_calls == []
    assert servers.row_gate_calls == [
        ({"id": CHANNEL_ID, "server_id": SERVER_ID}, VIEWER_ID)
    ]


def test_media_access_gate_legacy_stub_fallback(monkeypatch):
    """Stubs without the row gate keep the authoritative get_channel path."""
    servers = _Servers(visible=True, expose_row_gate=False)

    assert _call(monkeypatch, servers) is True

    assert servers.get_channel_calls == [(CHANNEL_ID, VIEWER_ID)]
    assert servers.row_gate_calls == []
