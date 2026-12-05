"""Voice send gate must reuse the srv_channels row it already loaded.

``_require_voice_send_access`` reverse-resolves a conversation-id alias to
its backing server channel with ``get_channel_by_conversation`` (a point read
of ``srv_channels`` returning ``{id, server_id}``), then called
``get_channel(channel_id, user_id)`` purely as a membership + channels.view
gate. That issued a second point read of the identical srv_channels row. The
row-accepting ``channel_row_visible`` gate makes the same live decision from
the row already in hand, so the second read is removed without weakening the
check. Stub servers modules without the row gate keep the authoritative
get_channel path.

Run with: pytest -n 0 src/tests/api/test_voice_send_channel_row_reuse.py
"""

import pytest

from src.api.routes.features import voice as route

pytestmark = pytest.mark.unit

USER_ID = 42
ALIAS_CONV_ID = 4242
REAL_CHANNEL_ID = 7001
SERVER_ID = 8001
ROW = {"id": REAL_CHANNEL_ID, "server_id": SERVER_ID}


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
        return dict(ROW)

    def get_channel(self, channel_id, user_id):
        # Real get_channel re-reads the same srv_channels row.
        self.channel_reads.append("by_id")
        self.get_channel_calls.append((int(channel_id), int(user_id)))
        return object() if self._visible else None

    def is_timed_out(self, user_id, server_id):
        return False

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        return True


def test_voice_send_gate_reuses_loaded_channel_row():
    servers = _Servers(visible=True)

    route._require_voice_send_access(servers, USER_ID, ALIAS_CONV_ID)

    # Only the reverse lookup reads srv_channels; the gate must not re-read it.
    assert servers.channel_reads == ["by_conversation"], servers.channel_reads
    assert servers.get_channel_calls == []
    assert servers.row_gate_calls == [(ROW, USER_ID)]


def test_voice_send_gate_denied_without_refetch():
    servers = _Servers(visible=False)

    with pytest.raises(PermissionError):
        route._require_voice_send_access(servers, USER_ID, ALIAS_CONV_ID)

    assert servers.channel_reads == ["by_conversation"], servers.channel_reads
    assert servers.get_channel_calls == []
    assert servers.row_gate_calls == [(ROW, USER_ID)]


def test_voice_send_gate_legacy_stub_fallback():
    """Stubs without the row gate keep the authoritative get_channel path."""
    servers = _Servers(visible=True, expose_row_gate=False)

    route._require_voice_send_access(servers, USER_ID, ALIAS_CONV_ID)

    assert servers.get_channel_calls == [(REAL_CHANNEL_ID, USER_ID)]
    assert servers.row_gate_calls == []
