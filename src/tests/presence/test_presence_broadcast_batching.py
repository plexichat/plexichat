"""PERF: identical presence re-asserts broadcast once per memo window.

A PRESENCE_UPDATE frame whose broadcast payload is identical to the one
already sent for that user inside the short window used to pay the full
fan-out every time: audience resolution, the live re-authorization lookups,
the cross-node publish and the per-recipient dispatch. The first frame of a
payload still broadcasts immediately (with the live re-check intact); only
byte-identical re-asserts inside the window are suppressed, and any payload
change -- status, custom text/emoji/expiry -- broadcasts again at once.
Assertions are call counts and scalar stats only.
"""

from types import SimpleNamespace

import pytest

import src.api as api
import src.api.routes.presence as proutes
import src.api.websocket as ws
from src.api.websocket.handlers.presence import (
    PresenceHandler,
    _PresenceBroadcastMemo,
)
from src.core.presence.models import UserStatus

SUBJECT = 9301
FRIENDS = [9101, 9102, 9103]


class _Rel:
    def __init__(self, counts):
        self.counts = counts

    def get_friend_ids(self, uid):
        self.counts["friend_ids"] += 1
        return list(FRIENDS) if uid == SUBJECT else []

    def get_all_blocked_ids(self, uid):
        return []


class _Srv:
    def __init__(self, counts):
        self.counts = counts

    def get_all_shared_member_ids(self, uid):
        self.counts["shared"] += 1
        return []


class _FakePresence:
    def set_status(self, uid, status):
        return SimpleNamespace(user_id=uid, status=status, custom_status=None)

    def get_presence(self, uid, use_cache=True):
        return SimpleNamespace(
            user_id=uid, status=UserStatus.ONLINE, custom_status=None
        )

    def set_custom_status(self, *a, **k):
        pass

    def clear_custom_status(self, uid):
        pass

    def set_activity(self, *a, **k):
        pass


class _Conn:
    is_authenticated = True
    user_id = SUBJECT


def _wire(monkeypatch, counts):
    monkeypatch.setattr(api, "get_relationships", lambda: _Rel(counts))
    monkeypatch.setattr(api, "get_servers", lambda: _Srv(counts))
    orig = proutes._get_presence_targets

    def counting(uid):
        counts["targets"] += 1
        return orig(uid)

    monkeypatch.setattr(proutes, "_get_presence_targets", counting)

    class Dispatcher:
        async def dispatch_event(self, event, user_ids):
            counts["dispatch"] += 1
            counts["last_status"] = event.data.get("status")
            return len(user_ids)

    monkeypatch.setattr(ws, "is_setup", lambda: True)
    monkeypatch.setattr(ws, "get_dispatcher", lambda: Dispatcher())
    return PresenceHandler(_FakePresence())


@pytest.mark.asyncio
async def test_identical_frames_broadcast_once(monkeypatch):
    counts = {"friend_ids": 0, "shared": 0, "targets": 0, "dispatch": 0}
    handler = _wire(monkeypatch, counts)

    for _ in range(20):
        await handler.handle_presence_update(_Conn(), {"status": "online"})

    assert counts["dispatch"] == 1
    assert counts["targets"] == 1
    # One cold audience resolution + one live re-authorization, not per frame.
    assert counts["friend_ids"] == 2
    assert counts["shared"] == 2
    stats = handler._broadcast_memo.stats()
    assert stats["hits"] == 19
    assert stats["misses"] == 1


@pytest.mark.asyncio
async def test_payload_change_broadcasts_immediately(monkeypatch):
    counts = {"friend_ids": 0, "shared": 0, "targets": 0, "dispatch": 0}
    handler = _wire(monkeypatch, counts)

    await handler.handle_presence_update(_Conn(), {"status": "online"})
    await handler.handle_presence_update(_Conn(), {"status": "online"})
    assert counts["dispatch"] == 1

    # Status change: not suppressed.
    await handler.handle_presence_update(_Conn(), {"status": "idle"})
    assert counts["dispatch"] == 2
    assert counts["last_status"] == "idle"

    # Custom-status change under the same status: not suppressed.
    await handler.handle_presence_update(
        _Conn(), {"status": "idle", "custom_status": "Busy"}
    )
    assert counts["dispatch"] == 3

    # The identical custom frame is suppressed again.
    await handler.handle_presence_update(
        _Conn(), {"status": "idle", "custom_status": "Busy"}
    )
    assert counts["dispatch"] == 3


@pytest.mark.asyncio
async def test_window_expiry_broadcasts_again(monkeypatch):
    counts = {"friend_ids": 0, "shared": 0, "targets": 0, "dispatch": 0}
    handler = _wire(monkeypatch, counts)
    clock = [1000.0]
    handler._broadcast_memo._clock = lambda: clock[0]

    await handler.handle_presence_update(_Conn(), {"status": "online"})
    clock[0] += 0.9
    await handler.handle_presence_update(_Conn(), {"status": "online"})
    assert counts["dispatch"] == 1

    clock[0] += 0.2  # past the 1s window
    await handler.handle_presence_update(_Conn(), {"status": "online"})
    assert counts["dispatch"] == 2


def test_broadcast_memo_is_bounded_under_distinct_user_flood():
    memo = _PresenceBroadcastMemo(
        max_entries=8, ttl_seconds=60, clock=lambda: 1000.0
    )
    for uid in range(500):
        assert memo.claim(uid, ("online", None, None, None)) is True

    assert memo.stats()["size"] == 8
    assert memo.stats()["max_entries"] == 8
    # A claimed payload inside the window is suppressed; a change is not.
    assert memo.claim(499, ("online", None, None, None)) is False
    assert memo.claim(499, ("idle", None, None, None)) is True
    assert memo.claim("bad-id", ("online", None, None, None)) is True
