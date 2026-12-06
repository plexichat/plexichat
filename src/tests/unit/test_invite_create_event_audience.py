"""INVITE_CREATE must not leak a fresh invite code to unauthorized members.

An invite code is a bearer credential: whoever holds it can join the server.
``emit_invite_create`` used to dispatch with only ``server_id``, which the
event router widened to every server member, so a member whose
``invites.create`` grant was revoked still received the brand-new code over
the gateway. The emitter now resolves an explicit audience (the inviter plus
members with invites.create/invites.manage).
"""

import pytest

import src.api as api
import src.core.events as events
from src.core.events import EventType, gateway_emit

pytestmark = pytest.mark.unit

SERVER = 9007199254741001
CHANNEL = 9007199254741002
INVITER = 9007199254741003
MANAGER = 9007199254741004
UNAUTHORIZED = 9007199254741005
CODE = "FRESH1234567890"


class _FakeServers:
    def __init__(self, allowed):
        self.allowed = set(allowed)

    def get_member_user_ids(self, server_id):
        return [INVITER, MANAGER, UNAUTHORIZED]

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


def _invite():
    return {
        "code": CODE,
        "server_id": SERVER,
        "channel_id": CHANNEL,
        "inviter_id": INVITER,
    }


def test_invite_create_code_is_scoped_to_authorized_members(monkeypatch, captured):
    monkeypatch.setattr(api, "get_servers", lambda: _FakeServers({INVITER, MANAGER}))

    gateway_emit.emit_invite_create(SERVER, _invite())

    assert len(captured) == 1
    event, kwargs = captured[0]
    assert event.event_type == EventType.INVITE_CREATE
    # Explicit audience: the router cannot widen it to all server members.
    audience = kwargs["user_ids"]
    assert audience is not None
    assert INVITER in audience
    assert MANAGER in audience
    assert UNAUTHORIZED not in audience
    # Authorized recipients still receive the code.
    assert event.data["invite"]["code"] == CODE


def test_invite_create_fails_closed_without_permission_source(monkeypatch, captured):
    monkeypatch.setattr(api, "get_servers", lambda: None)

    gateway_emit.emit_invite_create(SERVER, _invite())

    assert len(captured) == 1
    event, kwargs = captured[0]
    assert kwargs["user_ids"] == [INVITER]
    assert event.data["invite"]["code"] == CODE
