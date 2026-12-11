"""PERF: suppressed TYPING_STOP repeats skip the start-claim forget.

After the stop coalescer landed, ``handle_typing_stop`` still released the
start coalescer's claim (``_typing_dispatch_coalescer.forget``: key build +
lock + dict pop) BEFORE checking the stop claim, so every suppressed
repeat inside the 1s window paid that second coalescer hop for nothing.
The claiming stop had already forgotten the start claim, and any claiming
start since then would have forgotten the stop claim -- so while a stop
claim is live there is provably no start claim to release. Claiming first
(the ordering the start path already uses) makes suppressed repeats pay
one coalescer hop, not two, with identical dispatch behaviour.

Measured with counting fakes over 20 identical stops: start-forget calls
20 -> 1 (only the claiming stop), dispatches still 20 -> 1 via the stop
coalescer (hits=19, misses=1), and stop->start->stop transitions still
redispatch immediately. Assertions are call counts and scalars only.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import Mock

import src.api as api
import src.api.websocket as ws
import src.api.websocket.handlers.presence as hp
from src.api.websocket.connection import Connection, ConnectionState

USER = 4242
CHANNEL = 7777
SERVER = 5555
VIEWERS = [USER, 4343, 43]


class _Auth:
    def __init__(self, counts):
        self.counts = counts

    def get_user(self, user_id):
        self.counts["user"] += 1
        return SimpleNamespace(username=f"user-{user_id}")


class _Rel:
    def __init__(self, counts):
        self.counts = counts

    def get_all_blocked_ids(self, uid):
        self.counts["blocked"] += 1
        return []


class _Presence:
    def __init__(self, counts):
        self.counts = counts

    def start_typing(self, user_id, channel_id):
        self.counts["start_typing"] += 1

    def stop_typing(self, user_id, channel_id):
        self.counts["stop_typing"] += 1


class _CountingForget:
    """Proxy around the start coalescer counting ``forget`` calls."""

    def __init__(self, inner, counts):
        self._inner = inner
        self._counts = counts

    def forget(self, user_id, channel_id):
        self._counts["start_forget"] += 1
        return self._inner.forget(user_id, channel_id)

    def __getattr__(self, name):
        return getattr(self._inner, name)


def _wire(monkeypatch, counts):
    def get_channel(cid, uid):
        counts["audience"] += 1
        return SimpleNamespace(server_id=SERVER)

    servers = SimpleNamespace(
        get_channel=get_channel,
        get_member_user_ids=lambda sid, exclude_user_id=None: list(VIEWERS),
        has_permission=lambda uid, sid, perm, cid: uid in VIEWERS,
    )
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_messaging", lambda: None)
    monkeypatch.setattr(api, "get_auth", lambda: _Auth(counts))
    monkeypatch.setattr(api, "get_relationships", lambda: _Rel(counts))

    dispatched = []

    class Dispatcher:
        async def dispatch_event(self, event, user_ids):
            dispatched.append(
                (event.event_type.value, dict(event.data), list(user_ids))
            )
            return len(user_ids)

    monkeypatch.setattr(ws, "is_setup", lambda: True)
    monkeypatch.setattr(ws, "get_dispatcher", lambda: Dispatcher())

    hp._typing_audience_cache.clear()
    hp._typing_username_cache.clear()
    return dispatched


def _conn(user_id):
    conn = Connection(websocket=Mock(), connection_id=f"c-{user_id}")
    conn.user_id = user_id
    conn.state = ConnectionState.READY
    return conn


def _counts():
    return {
        "user": 0,
        "blocked": 0,
        "audience": 0,
        "start_typing": 0,
        "stop_typing": 0,
        "start_forget": 0,
    }


def _handler(counts):
    handler = hp.PresenceHandler(presence_module=_Presence(counts))
    handler._typing_dispatch_coalescer = _CountingForget(
        handler._typing_dispatch_coalescer, counts
    )
    return handler


def _start(handler, uid, cid):
    asyncio.run(handler.handle_typing_start(_conn(uid), {"channel_id": str(cid)}))


def _stop(handler, uid, cid):
    asyncio.run(handler.handle_typing_stop(_conn(uid), {"channel_id": str(cid)}))


def test_suppressed_stop_repeats_skip_the_start_forget(monkeypatch):
    counts = _counts()
    dispatched = _wire(monkeypatch, counts)
    handler = _handler(counts)

    for _ in range(20):
        _stop(handler, USER, CHANNEL)

    # Only the claiming stop releases the start claim; the 19 suppressed
    # repeats return on the stop-claim hit before reaching forget().
    assert counts["start_forget"] == 1
    assert counts["stop_typing"] == 1
    assert counts["audience"] == 1
    assert len(dispatched) == 1
    stats = handler._typing_stop_coalescer.stats()
    assert stats["hits"] == 19
    assert stats["misses"] == 1


def test_claim_first_preserves_stop_start_transitions(monkeypatch):
    counts = _counts()
    dispatched = _wire(monkeypatch, counts)
    handler = _handler(counts)

    _start(handler, USER, CHANNEL)
    _stop(handler, USER, CHANNEL)  # claiming stop releases the start claim
    _stop(handler, USER, CHANNEL)  # suppressed repeat: no forget, no dispatch
    _start(handler, USER, CHANNEL)  # must dispatch: claiming stop forgot it
    _start(handler, USER, CHANNEL)  # suppressed repeat
    _stop(handler, USER, CHANNEL)  # must dispatch: claiming start forgot it

    kinds = [t for t, _d, _ids in dispatched]
    assert kinds.count("TYPING_START") == 2
    assert kinds.count("TYPING_STOP") == 2
    assert counts["start_forget"] == 2  # one per claiming stop
    assert counts["start_typing"] == 2
    assert counts["stop_typing"] == 2
