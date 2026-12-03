"""Transcript-export view gate must reuse the srv_channels row it already loaded.

``_require_export_channel_view`` reverse-resolves a conversation-id alias to
its backing server channel with ``get_channel_by_conversation`` (a point read
of ``srv_channels`` returning ``{id, server_id}``), then called
``get_channel(channel_id, user_id)`` purely as a membership + channels.view
gate. That issued a second point read of the identical srv_channels row. The
row-accepting ``channel_row_visible`` gate makes the same live decision from
the row already in hand, so the second read is removed without weakening the
check.

Run with: pytest -n 0 src/tests/api/test_export_channel_view_row_reuse.py
"""

import pytest
from fastapi import HTTPException

from src.api.routes.messages.export import _require_export_channel_view

pytestmark = pytest.mark.unit

USER_ID = 42
ALIAS_CONV_ID = 4242
REAL_CHANNEL_ID = 7001
ROW = {"id": REAL_CHANNEL_ID, "server_id": 8001}


class _Servers:
    """Servers module whose reverse lookup yields a full srv_channels row."""

    def __init__(self, *, visible=True, expose_row_gate=True):
        self._visible = visible
        self.conversation_reads = []
        self.real_channel_reads = []
        self.alias_get_channel_calls = []
        self.row_gate_calls = []
        if expose_row_gate:

            def channel_row_visible(channel_row, user_id):
                self.row_gate_calls.append((dict(channel_row), int(user_id)))
                return self._visible

            self.channel_row_visible = channel_row_visible

    def get_channel_by_conversation(self, conversation_id):
        # SELECT id, server_id FROM srv_channels ... -> one row read.
        self.conversation_reads.append(int(conversation_id))
        return dict(ROW)

    def get_channel(self, channel_id, user_id):
        if int(channel_id) == REAL_CHANNEL_ID:
            # Real get_channel re-reads the same srv_channels row.
            self.real_channel_reads.append((int(channel_id), int(user_id)))
            return object() if self._visible else None
        self.alias_get_channel_calls.append((int(channel_id), int(user_id)))
        return None

    def channel_exists(self, channel_id):
        return False


def test_export_view_gate_reuses_loaded_channel_row():
    servers = _Servers(visible=True)

    _require_export_channel_view(servers, ALIAS_CONV_ID, USER_ID)

    assert servers.conversation_reads == [ALIAS_CONV_ID]
    # Only the reverse lookup reads the real channel row; the gate must not
    # re-read it through get_channel(REAL_CHANNEL_ID, ...).
    assert servers.real_channel_reads == [], servers.real_channel_reads
    assert servers.row_gate_calls == [(ROW, USER_ID)]


def test_export_view_gate_denied_without_refetch():
    servers = _Servers(visible=False)

    with pytest.raises(HTTPException) as ei:
        _require_export_channel_view(servers, ALIAS_CONV_ID, USER_ID)
    assert ei.value.status_code == 404

    assert servers.real_channel_reads == [], servers.real_channel_reads
    assert servers.row_gate_calls == [(ROW, USER_ID)]


def test_export_view_gate_legacy_stub_fallback():
    """Stubs without the row gate keep the authoritative get_channel path."""
    servers = _Servers(visible=True, expose_row_gate=False)

    _require_export_channel_view(servers, ALIAS_CONV_ID, USER_ID)

    assert servers.real_channel_reads == [(REAL_CHANNEL_ID, USER_ID)]
    assert servers.row_gate_calls == []
