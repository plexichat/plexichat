"""SECURITY: GET /users/@me/unread must gate each channel's read permission.

``messaging.get_unread_count(user)`` seeds one row per ``msg_participants``
entry. For a server channel, participation is parent-server membership, so a
member denied the channel's ``messages.read`` grant still gets a row. Before
the fix the aggregate ``/users/@me/unread`` route returned all of them,
disclosing a private channel's existence and unread count to a viewer who
cannot read it. The single-channel unread route and ``recent-chats`` already
apply a per-channel viewer/read gate; the aggregate route must do the same.

Run with: pytest src/tests/api/test_me_unread_private_channel_gate.py -q -n 0
"""

from types import SimpleNamespace

import pytest

import src.api as api
from src.api.routes.messages import read_receipts

pytestmark = [pytest.mark.unit, pytest.mark.security]

USER = 42
PRIVATE_CHANNEL = 6000
PRIVATE_CONV = 7000  # conversation linked to PRIVATE_CHANNEL
READABLE_CHANNEL = 6100
READABLE_CONV = 7100
DM_CONV = 8000
SERVER = 7


def _token():
    return SimpleNamespace(token_type="user", user_id=USER)


class _Messaging:
    def get_unread_count(self, user_id):
        return {PRIVATE_CONV: 3, READABLE_CONV: 1, DM_CONV: 2}


class _Servers:
    """Membership grants participation in every channel; read is per-channel."""

    def __init__(self, *, private_read=False, readable_read=True, raise_on_read=False):
        self.private_read = private_read
        self.readable_read = readable_read
        self.raise_on_read = raise_on_read
        self.checked = []

    def channel_exists(self, channel_id):
        return channel_id in (PRIVATE_CHANNEL, READABLE_CHANNEL)

    def get_channel_by_conversation(self, conversation_id):
        return {
            PRIVATE_CONV: {"id": PRIVATE_CHANNEL, "server_id": SERVER},
            READABLE_CONV: {"id": READABLE_CHANNEL, "server_id": SERVER},
        }.get(conversation_id)

    def get_channel(self, channel_id, user_id):
        # channels.view granted for both channels (as on the single route)
        return SimpleNamespace(server_id=SERVER)

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.checked.append((user_id, server_id, permission, channel_id))
        if self.raise_on_read and channel_id in (PRIVATE_CHANNEL, READABLE_CHANNEL):
            raise RuntimeError("permission store down")
        if permission != "messages.read":
            return True
        if channel_id == PRIVATE_CHANNEL:
            return self.private_read
        if channel_id == READABLE_CHANNEL:
            return self.readable_read
        return False


@pytest.fixture(autouse=True)
def _wire(monkeypatch):
    holder = {"servers": None}
    monkeypatch.setattr(api, "get_messaging", lambda: _Messaging())
    monkeypatch.setattr(api, "get_servers", lambda: holder["servers"])
    return holder


def _call(holder, servers):
    holder["servers"] = servers
    # Bypass the @cached wrapper so every case exercises the handler body
    # without cross-test cache interference.
    return read_receipts.get_all_unread_counts.__wrapped__(current_user=_token())


def _counts(response):
    return response.unread_counts


class TestAggregateUnreadViewerGate:
    def test_private_channel_count_dropped(self, _wire):
        servers = _Servers(private_read=False, readable_read=True)
        counts = _counts(_call(_wire, servers))
        assert str(PRIVATE_CONV) not in counts
        assert (USER, SERVER, "messages.read", PRIVATE_CHANNEL) in servers.checked

    def test_readable_channel_and_dm_preserved(self, _wire):
        servers = _Servers(private_read=False, readable_read=True)
        counts = _counts(_call(_wire, servers))
        assert counts == {str(READABLE_CONV): 1, str(DM_CONV): 2}
        assert counts[str(READABLE_CONV)] == 1
        assert (USER, SERVER, "messages.read", READABLE_CHANNEL) in servers.checked

    def test_private_channel_kept_when_read_granted(self, _wire):
        servers = _Servers(private_read=True, readable_read=True)
        counts = _counts(_call(_wire, servers))
        assert counts == {
            str(PRIVATE_CONV): 3,
            str(READABLE_CONV): 1,
            str(DM_CONV): 2,
        }

    def test_permission_error_fails_closed(self, _wire):
        servers = _Servers(private_read=True, readable_read=True, raise_on_read=True)
        counts = _counts(_call(_wire, servers))
        assert str(PRIVATE_CONV) not in counts
        assert str(READABLE_CONV) not in counts
        assert counts == {str(DM_CONV): 2}

    def test_unwired_servers_fails_closed(self, _wire):
        counts = _counts(_call(_wire, None))
        assert counts == {}
