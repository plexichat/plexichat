"""Focused regression for redundant presence writes on repeated status frames.

A PRESENCE_UPDATE frame used to call ``presence.set_status`` unconditionally.
That rewrote the status row, rehydrated the full presence row and refreshed the
cache even when the client only re-asserted its current status. These tests pin
the bounded per-user write window, the resulting persisted values, and the
preserved dispatch/visibility semantics. Assertions are call counts and scalar
attribute values only -- no timing measurement.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from src.api.websocket.handlers.presence import (
    PresenceHandler,
    _PresenceStatusMemo,
)
from src.core.presence.models import UserStatus

USER = 4242


class _FakePresence:
    """Counts the expensive presence calls made by the gateway handler."""

    def __init__(self):
        self.set_status_calls = []
        self.get_presence_calls = []
        self.custom_status_calls = []

    def set_status(self, user_id, status):
        self.set_status_calls.append((user_id, status))
        return SimpleNamespace(
            user_id=user_id,
            status=status,
            custom_status=None,
            activity=None,
            last_seen=100,
            updated_at=100,
        )

    def get_presence(self, user_id, use_cache=True):
        self.get_presence_calls.append((user_id, use_cache))
        return SimpleNamespace(
            user_id=user_id,
            status=UserStatus.ONLINE,
            custom_status=None,
            activity=None,
            last_seen=100,
            updated_at=100,
        )

    def set_custom_status(self, user_id, text, emoji, expires_at=None):
        self.custom_status_calls.append((user_id, text, emoji, expires_at))

    def clear_custom_status(self, user_id):
        self.custom_status_calls.append((user_id, None, None, None))


class _Conn:
    is_authenticated = True
    user_id = USER


def _handler():
    presence = _FakePresence()
    handler = PresenceHandler(presence)
    handler._dispatch_presence_to_friends = AsyncMock()
    clock = [1000.0]
    handler._status_memo._clock = lambda: clock[0]
    return handler, presence, clock


def _dispatched_statuses(handler):
    return [
        call.args[1] for call in handler._dispatch_presence_to_friends.await_args_list
    ]


@pytest.mark.asyncio
async def test_repeated_identical_status_frames_write_once():
    handler, presence, _clock = _handler()

    for _ in range(5):
        await handler.handle_presence_update(_Conn(), {"status": "online"})

    assert len(presence.set_status_calls) == 1
    assert presence.set_status_calls[0] == (USER, UserStatus.ONLINE)
    assert handler._status_memo.stats()["hits"] == 4
    # Event semantics: every frame is still dispatched with the same payload.
    assert handler._dispatch_presence_to_friends.await_count == 5
    assert _dispatched_statuses(handler) == ["online"] * 5
    # Skipped frames only reuse the cached row for broadcast fields; they
    # never rewrite state and never ask for a fresh (DB) presence read.
    assert len(presence.get_presence_calls) == 4
    assert all(call[1] is True for call in presence.get_presence_calls)


@pytest.mark.asyncio
async def test_window_boundary_forces_a_fresh_write():
    handler, presence, clock = _handler()

    await handler.handle_presence_update(_Conn(), {"status": "online"})
    clock[0] += 0.9
    await handler.handle_presence_update(_Conn(), {"status": "online"})
    assert len(presence.set_status_calls) == 1

    clock[0] += 0.2  # past the 1s window -> new claim
    await handler.handle_presence_update(_Conn(), {"status": "online"})

    assert len(presence.set_status_calls) == 2
    assert handler._dispatch_presence_to_friends.await_count == 3


@pytest.mark.asyncio
async def test_status_change_forces_a_fresh_write():
    handler, presence, _clock = _handler()

    await handler.handle_presence_update(_Conn(), {"status": "online"})
    await handler.handle_presence_update(_Conn(), {"status": "idle"})

    assert len(presence.set_status_calls) == 2
    assert presence.set_status_calls[1] == (USER, UserStatus.IDLE)
    assert _dispatched_statuses(handler) == ["online", "idle"]


@pytest.mark.asyncio
async def test_invisible_frames_keep_broadcast_scrubbing():
    handler, presence, _clock = _handler()

    for _ in range(3):
        await handler.handle_presence_update(
            _Conn(), {"status": "invisible", "custom_status": "secret"}
        )

    # The persisted row still records the raw status once.
    assert len(presence.set_status_calls) == 1
    assert presence.set_status_calls[0][1] == UserStatus.INVISIBLE
    # Visibility rule: every broadcast frame renders an invisible user as
    # offline with no custom status/emoji, on the coalesced frames too.
    assert handler._dispatch_presence_to_friends.await_count == 3
    for call in handler._dispatch_presence_to_friends.await_args_list:
        payload = {
            "status": call.args[1],
            "custom_status": call.args[2],
            "custom_emoji": call.args[3],
        }
        assert payload["status"] == "offline"
        assert payload["custom_status"] is None
        assert payload["custom_emoji"] is None


@pytest.mark.asyncio
async def test_real_write_reuses_its_presence_without_second_read():
    handler, presence, _clock = _handler()

    await handler.handle_presence_update(_Conn(), {"status": "online"})

    assert len(presence.set_status_calls) == 1
    assert presence.get_presence_calls == []


@pytest.mark.asyncio
async def test_custom_status_expiry_is_persisted_and_broadcast():
    """A preset expiry reaches both the stored row and the fan-out frame."""
    import time

    handler, presence, _clock = _handler()
    before = int(time.time() * 1000)

    await handler.handle_presence_update(
        _Conn(),
        {
            "status": "dnd",
            "custom_status": "Busy",
            "custom_status_expiry": "1h",
        },
    )

    stored = presence.custom_status_calls[0]
    assert stored[1] == "Busy"
    assert before + 60 * 60 * 1000 <= stored[3]
    assert stored[3] <= int(time.time() * 1000) + 60 * 60 * 1000
    dispatched = handler._dispatch_presence_to_friends.await_args
    assert dispatched.args[4] == stored[3]


@pytest.mark.asyncio
async def test_invalid_custom_status_expiry_closes_the_frame():
    handler, presence, _clock = _handler()

    _op, _data, close = await handler.handle_presence_update(
        _Conn(),
        {
            "status": "online",
            "custom_status": "Busy",
            "custom_status_expiry": "1w",
        },
    )

    assert close is not None
    assert presence.custom_status_calls == []


def test_status_memo_is_bounded_under_distinct_user_flood():
    memo = _PresenceStatusMemo(max_entries=8, ttl_seconds=60, clock=lambda: 1000.0)
    for uid in range(500):
        memo.put(uid, "online")

    assert memo.stats()["size"] == 8
    assert memo.stats()["max_entries"] == 8
