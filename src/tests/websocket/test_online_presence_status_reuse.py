"""Focused regression for a duplicated presence read on the connect path.

A websocket connect that transitions an OFFLINE user online calls
``presence.set_status``, which already rehydrates and returns the row, and then
used to issue a second ``get_presence`` solely for the broadcast's custom
status. This pins the single-read behaviour and the preserved broadcast values
using call counts and scalar attributes only -- no timing measurement.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from src.api.websocket.handlers.connection import ConnectionHandler
from src.core.presence.models import UserStatus

USER = 5151


def _presence(status, custom=None):
    return SimpleNamespace(
        user_id=USER,
        status=status,
        custom_status=custom,
        activity=None,
        last_seen=100,
        updated_at=100,
    )


class _FakePresence:
    def __init__(self, status, custom=None):
        self.status = status
        self.custom = custom
        self.set_status_calls = []
        self.get_presence_calls = []
        self.get_status_calls = []

    def get_status(self, user_id):
        self.get_status_calls.append(user_id)
        return self.status

    def set_status(self, user_id, status):
        self.set_status_calls.append((user_id, status))
        return _presence(status, self.custom)

    def get_presence(self, user_id, use_cache=True):
        self.get_presence_calls.append((user_id, use_cache))
        return _presence(UserStatus.ONLINE, self.custom)


def _handler(presence):
    handler = ConnectionHandler(None, presence_module=presence)
    handler._dispatch_presence_to_friends = AsyncMock()
    return handler


@pytest.mark.asyncio
async def test_offline_connect_reuses_status_write_result():
    custom = SimpleNamespace(
        text="back soon", emoji="wave", expires_at=None, created_at=1
    )
    presence = _FakePresence(UserStatus.OFFLINE, custom)
    handler = _handler(presence)

    await handler._dispatch_online_presence(USER)

    assert presence.get_status_calls == [USER]
    assert presence.set_status_calls == [(USER, UserStatus.ONLINE)]
    # The row rehydrated by set_status is reused: no second presence read.
    assert presence.get_presence_calls == []
    handler._dispatch_presence_to_friends.assert_awaited_once_with(
        USER, "online", "back soon", "wave", None
    )


@pytest.mark.asyncio
async def test_offline_connect_forwards_custom_status_expiry():
    """A reconnect re-broadcast keeps the persisted expiry, not just the text."""
    custom = SimpleNamespace(
        text="Busy", emoji=None, expires_at=4102444800000, created_at=1
    )
    presence = _FakePresence(UserStatus.OFFLINE, custom)
    handler = _handler(presence)

    await handler._dispatch_online_presence(USER)

    handler._dispatch_presence_to_friends.assert_awaited_once_with(
        USER, "online", "Busy", None, 4102444800000
    )


@pytest.mark.asyncio
async def test_non_offline_connect_keeps_explicit_presence_lookup():
    presence = _FakePresence(UserStatus.DND, None)
    handler = _handler(presence)

    await handler._dispatch_online_presence(USER)

    assert presence.set_status_calls == []
    assert presence.get_presence_calls == [(USER, True)]
    handler._dispatch_presence_to_friends.assert_awaited_once_with(
        USER, "dnd", None, None, None
    )


@pytest.mark.asyncio
async def test_failed_status_write_falls_back_to_explicit_lookup():
    class _FailingPresence(_FakePresence):
        def set_status(self, user_id, status):
            self.set_status_calls.append((user_id, status))
            raise RuntimeError("write failed")

    presence = _FailingPresence(UserStatus.OFFLINE, None)
    handler = _handler(presence)

    await handler._dispatch_online_presence(USER)

    assert presence.get_presence_calls == [(USER, True)]
    handler._dispatch_presence_to_friends.assert_awaited_once_with(
        USER, "offline", None, None, None
    )
