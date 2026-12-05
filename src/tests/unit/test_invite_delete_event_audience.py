"""INVITE_DELETE must not hand the invite code to every server member.

``emit_invite_delete`` used to dispatch with only ``server_id``, which the
event router widened to every member of the server. The payload carries
``code`` -- an invite code is a bearer credential (the same secret that
INVITE_CREATE is scoped for and that is redacted from logs elsewhere). This
module pins the audience to invite-authorized members and the fail-closed
behavior.
"""

import pytest

import src.api as api
import src.core.events as events
from src.core.events import EventType, gateway_emit

pytestmark = pytest.mark.unit

SERVER = 9007199254742001
MANAGER = 9007199254742002
CREATOR = 9007199254742003
UNAUTHORIZED = 9007199254742004
CODE = "OLD1234567890ABC"


class _FakeServers:
    def __init__(self, allowed):
        self.allowed = set(allowed)

    def get_member_user_ids(self, server_id):
        if server_id != SERVER:
            return []
        return [MANAGER, CREATOR, UNAUTHORIZED]

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        if permission not in ("invites.create", "invites.manage"):
            return False
        return user_id in self.allowed


@pytest.fixture
def captured(monkeypatch):
    collected = []

    def _dispatch(event, **kwargs):
        collected.append((event, kwargs))
        return 1

    monkeypatch.setattr(events, "is_setup", lambda: True)
    monkeypatch.setattr(events, "dispatch", _dispatch)
    return collected


def test_invite_delete_code_is_scoped_to_authorized_members(monkeypatch, captured):
    monkeypatch.setattr(api, "get_servers", lambda: _FakeServers({MANAGER, CREATOR}))

    gateway_emit.emit_invite_delete(SERVER, CODE)

    assert len(captured) == 1
    event, kwargs = captured[0]
    assert event.event_type == EventType.INVITE_DELETE
    audience = kwargs["user_ids"]
    assert audience is not None
    assert MANAGER in audience
    assert CREATOR in audience
    assert UNAUTHORIZED not in audience
    # Authorized recipients still receive the code.
    assert event.data["code"] == CODE


def test_invite_delete_fails_closed_without_permission_source(monkeypatch, captured):
    monkeypatch.setattr(api, "get_servers", lambda: None)

    gateway_emit.emit_invite_delete(SERVER, CODE)

    assert len(captured) == 1
    event, kwargs = captured[0]
    assert kwargs["user_ids"] == []
    assert event.data["code"] == CODE


def test_invite_delete_fails_closed_without_server_id(monkeypatch, captured):
    monkeypatch.setattr(api, "get_servers", lambda: _FakeServers({MANAGER, CREATOR}))

    gateway_emit.emit_invite_delete(0, CODE)

    assert len(captured) == 1
    event, kwargs = captured[0]
    assert kwargs["user_ids"] == []
