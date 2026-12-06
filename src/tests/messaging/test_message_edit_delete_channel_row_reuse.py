"""Message view gate must reuse the srv_channels row it already loaded.

``_can_view_conversation_messages`` reverse-resolves a conversation-id alias
to its backing server channel with ``get_channel_by_conversation`` (a point
read of ``srv_channels`` returning ``{id, server_id}``), then called
``get_channel(channel_id, user_id)`` purely as a membership + channels.view
gate. That issued a second point read of the identical srv_channels row. The
row-accepting ``channel_row_visible`` gate makes the same live decision from
the row already in hand, so the second read is removed without weakening the
check. Stub servers modules without the row gate keep the authoritative
get_channel path.

Run with: pytest -n 0 src/tests/messaging/test_message_edit_delete_channel_row_reuse.py
"""

import pytest

from src.core.messaging.services.message import edit_delete as route

pytestmark = pytest.mark.unit

USER_ID = 42
CONV_ID = 7002
CHANNEL_ID = 7001
SERVER_ID = 8001
ROW = {"id": CHANNEL_ID, "server_id": SERVER_ID}


class _Servers:
    """Servers module whose reverse lookup yields a full srv_channels row."""

    def __init__(self, *, visible=True, expose_row_gate=True):
        self._visible = visible
        self.reverse_reads = []
        self.get_channel_calls = []
        self.row_gate_calls = []
        if expose_row_gate:

            def channel_row_visible(channel_row, user_id):
                self.row_gate_calls.append((dict(channel_row), int(user_id)))
                return self._visible

            self.channel_row_visible = channel_row_visible

    def get_channel_by_conversation(self, conversation_id):
        # SELECT id, server_id FROM srv_channels ... -> one row read.
        self.reverse_reads.append(int(conversation_id))
        return dict(ROW)

    def get_channel(self, channel_id, user_id):
        # Real get_channel re-reads the same srv_channels row.
        self.get_channel_calls.append((int(channel_id), int(user_id)))
        return object() if self._visible else None


def test_message_view_gate_reuses_loaded_channel_row(monkeypatch):
    servers = _Servers(visible=True)
    monkeypatch.setattr(route, "_get_servers_module", lambda: servers)

    assert route._can_view_conversation_messages(USER_ID, CONV_ID) is True

    assert servers.reverse_reads == [CONV_ID]
    # Only the reverse lookup reads srv_channels; the gate must not re-read it.
    assert servers.get_channel_calls == [], servers.get_channel_calls
    assert servers.row_gate_calls == [(ROW, USER_ID)]


def test_message_view_gate_denies_from_reused_row(monkeypatch):
    servers = _Servers(visible=False)
    monkeypatch.setattr(route, "_get_servers_module", lambda: servers)

    assert route._can_view_conversation_messages(USER_ID, CONV_ID) is False
    assert servers.get_channel_calls == [], servers.get_channel_calls
    assert servers.row_gate_calls == [(ROW, USER_ID)]


def test_message_view_gate_falls_back_without_row_gate(monkeypatch):
    """A stub servers module without the row gate keeps the authoritative path."""
    servers = _Servers(visible=True, expose_row_gate=False)
    monkeypatch.setattr(route, "_get_servers_module", lambda: servers)

    assert route._can_view_conversation_messages(USER_ID, CONV_ID) is True
    assert servers.get_channel_calls == [(CHANNEL_ID, USER_ID)]
    assert servers.row_gate_calls == []
