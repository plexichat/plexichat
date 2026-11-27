"""Artifact inline-message gate must reuse the backing-channel row it loaded.

``_can_emit_artifact_message`` reverse-resolves the conversation to its backing
server channel with ``get_channel_by_conversation`` (a SELECT on ``srv_channels``
returning ``{id, server_id}``), then used to call ``get_channel(cid, user)``
purely as a membership + ``channels.view`` gate. That helper issues a second
point read of the identical ``srv_channels`` row. The row-accepting
``channel_row_visible`` gate makes the same live decision from the row already
in hand, so the second read is removed without weakening the check.
"""

import pytest

import src.api as api
from src.api.routes.artifacts_helpers import _can_emit_artifact_message

pytestmark = pytest.mark.unit

CHANNEL_ID = 123456789
SERVER_ID = 987654321
USER_ID = 555555555
CONVERSATION_ID = 444444444


class _FakeServers:
    def __init__(
        self, *, visible=True, timed_out=False, send=True, expose_row_gate=True
    ):
        self._visible = visible
        self._timed_out = timed_out
        self._send = send
        # Every srv_channels read, in order.
        self.channel_reads = []
        self.row_gate_calls = []
        self.get_channel_calls = []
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
        # Real ServerManager.get_channel re-reads the same srv_channels row.
        self.channel_reads.append("by_id")
        self.get_channel_calls.append((int(channel_id), int(user_id)))
        return object() if self._visible else None

    def is_timed_out(self, user_id, server_id):
        return self._timed_out

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        return self._send


def _call(monkeypatch, servers):
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    return _can_emit_artifact_message(CONVERSATION_ID, USER_ID)


def test_artifact_message_gate_reuses_loaded_channel_row(monkeypatch):
    servers = _FakeServers(visible=True, send=True)

    assert _call(monkeypatch, servers) is True

    # Only the reverse lookup reads srv_channels; the gate must not re-read it.
    assert servers.channel_reads == ["by_conversation"], servers.channel_reads
    assert servers.get_channel_calls == []
    assert servers.row_gate_calls == [
        ({"id": CHANNEL_ID, "server_id": SERVER_ID}, USER_ID)
    ]


def test_artifact_message_gate_denied_without_refetch(monkeypatch):
    servers = _FakeServers(visible=False)

    assert _call(monkeypatch, servers) is False

    assert servers.channel_reads == ["by_conversation"], servers.channel_reads
    assert servers.get_channel_calls == []
    assert servers.row_gate_calls == [
        ({"id": CHANNEL_ID, "server_id": SERVER_ID}, USER_ID)
    ]


def test_artifact_message_gate_legacy_stub_fallback(monkeypatch):
    """Stubs without the row gate keep the authoritative get_channel path."""
    servers = _FakeServers(visible=True, expose_row_gate=False)

    assert _call(monkeypatch, servers) is True

    assert servers.get_channel_calls == [(CHANNEL_ID, USER_ID)]
    assert servers.row_gate_calls == []
