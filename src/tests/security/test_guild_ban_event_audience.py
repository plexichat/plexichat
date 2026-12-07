"""GUILD_BAN events must not disclose moderation data to every member.

``GUILD_BAN_ADD`` carries the moderator-supplied ban ``reason`` and both ban
events name the sanctioned user. The emitter dispatched with only
``server_id``, which the event router widened to every server member holding
the (default-on) ``GUILD_BANS`` intent -- while the REST ban list requires
``members.ban`` or ``bans.view``. The emitters now resolve an explicit,
permission-filtered audience and fail closed when no permission source is
wired.
"""

import pytest

import src.api as api
import src.core.events as events
from src.core.events import EventType, gateway_emit

pytestmark = pytest.mark.unit

SERVER = 9007199254742001
TARGET = 9007199254742002
MODERATOR = 9007199254742003
BAN_VIEWER = 9007199254742004
UNAUTHORIZED = 9007199254742005
REASON = "moderator-only note"


class _FakeServers:
    def __init__(self, grants):
        self.grants = grants

    def get_member_user_ids(self, server_id):
        return [MODERATOR, BAN_VIEWER, UNAUTHORIZED]

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        return permission in self.grants.get(user_id, set())


@pytest.fixture
def captured(monkeypatch):
    collected = []

    def _dispatch(event, **kwargs):
        collected.append((event, kwargs))
        return 1

    monkeypatch.setattr(events, "is_setup", lambda: True)
    monkeypatch.setattr(events, "dispatch", _dispatch)
    return collected


def _authorized_servers():
    return _FakeServers(
        {
            MODERATOR: {"members.ban"},
            BAN_VIEWER: {"bans.view"},
        }
    )


def test_ban_add_reason_is_scoped_to_ban_authorized_members(monkeypatch, captured):
    monkeypatch.setattr(api, "get_servers", _authorized_servers)

    gateway_emit.emit_guild_ban_add(SERVER, TARGET, reason=REASON)

    assert len(captured) == 1
    event, kwargs = captured[0]
    assert event.event_type == EventType.GUILD_BAN_ADD
    # Explicit audience: the router cannot widen it to all server members.
    assert kwargs["user_ids"] == [MODERATOR, BAN_VIEWER]
    assert UNAUTHORIZED not in kwargs["user_ids"]
    # Authorized recipients still receive the moderation payload.
    assert event.data["reason"] == REASON
    assert event.data["user_id"] == str(TARGET)


def test_ban_remove_is_scoped_to_ban_authorized_members(monkeypatch, captured):
    monkeypatch.setattr(api, "get_servers", _authorized_servers)

    gateway_emit.emit_guild_ban_remove(SERVER, TARGET)

    assert len(captured) == 1
    event, kwargs = captured[0]
    assert event.event_type == EventType.GUILD_BAN_REMOVE
    assert kwargs["user_ids"] == [MODERATOR, BAN_VIEWER]
    assert UNAUTHORIZED not in kwargs["user_ids"]


def test_ban_event_fails_closed_without_permission_source(monkeypatch, captured):
    monkeypatch.setattr(api, "get_servers", lambda: None)

    gateway_emit.emit_guild_ban_add(SERVER, TARGET, reason=REASON)

    assert len(captured) == 1
    _, kwargs = captured[0]
    # An explicit empty list is never widened by the router.
    assert kwargs["user_ids"] == []
