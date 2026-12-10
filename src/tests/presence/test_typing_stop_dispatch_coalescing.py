"""PERF: sub-second TYPING_STOP bursts dispatch once per (user, channel).

The start coalescer (see test_typing_dispatch_coalescing) collapsed
sub-second TYPING_START bursts, but every gateway TYPING_STOP frame still
paid the full fan-out: the presence ``stop_typing`` threadpool hop (Valkey
SREMs + DB DELETE per frame), the audience threadpool hop (including the
per-frame two-way block lookup on a warm audience) and the cross-node
dispatch -- even for byte-identical repeats inside one second (multi-tab
same user, stop fired by both blur and send-message handlers, retries).

A leading-edge per-(user, channel) claim now coalesces those stop bursts
with the same 1s window as the start coalescer: the first stop runs the
unchanged path and dispatches at once; identical repeats inside the
window are suppressed (recipients already hold the cleared indicator).
A claiming START forgets the stop claim, so start->stop always
redispatches at once even well inside the window. Assertions are call
counts and scalar stats only.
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
OTHER = 4343
CHANNEL = 7777
CHANNEL2 = 8888
SERVER = 5555
VIEWERS = [USER, OTHER, 43]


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
    return {"user": 0, "blocked": 0, "audience": 0, "start_typing": 0, "stop_typing": 0}


def _start(handler, uid, cid):
    asyncio.run(handler.handle_typing_start(_conn(uid), {"channel_id": str(cid)}))


def _stop(handler, uid, cid):
    asyncio.run(handler.handle_typing_stop(_conn(uid), {"channel_id": str(cid)}))


def test_typing_stop_burst_dispatches_once_per_window(monkeypatch):
    counts = _counts()
    dispatched = _wire(monkeypatch, counts)
    handler = hp.PresenceHandler(presence_module=_Presence(counts))

    for _ in range(20):
        _stop(handler, USER, CHANNEL)

    # Before coalescing every counter was 20 (one full fan-out per frame).
    assert counts["audience"] == 1
    assert counts["blocked"] == 1
    assert counts["stop_typing"] == 1
    stops = [d for t, d, _ in dispatched if t == "TYPING_STOP"]
    assert len(stops) == 1
    stats = handler._typing_stop_coalescer.stats()
    assert stats["hits"] == 19
    assert stats["misses"] == 1


def test_typing_start_releases_the_stop_claim(monkeypatch):
    counts = _counts()
    dispatched = _wire(monkeypatch, counts)
    handler = hp.PresenceHandler(presence_module=_Presence(counts))

    _start(handler, USER, CHANNEL)
    _stop(handler, USER, CHANNEL)
    _stop(handler, USER, CHANNEL)  # suppressed inside the window
    _start(handler, USER, CHANNEL)  # claiming start releases the stop claim
    _stop(handler, USER, CHANNEL)  # stop->start->stop dispatches again at once

    kinds = [t for t, _d, _ids in dispatched]
    assert kinds.count("TYPING_START") == 2
    assert kinds.count("TYPING_STOP") == 2
    assert counts["stop_typing"] == 2
    assert counts["start_typing"] == 2


def test_typing_stop_coalesce_is_per_user_channel_and_expires(monkeypatch):
    counts = _counts()
    dispatched = _wire(monkeypatch, counts)
    handler = hp.PresenceHandler(presence_module=_Presence(counts))
    clock = [1000.0]
    handler._typing_stop_coalescer._clock = lambda: clock[0]

    _stop(handler, USER, CHANNEL)
    _stop(handler, USER, CHANNEL2)  # different channel: not suppressed
    _stop(handler, OTHER, CHANNEL)  # different user: not suppressed
    _stop(handler, USER, CHANNEL)  # identical repeat: suppressed
    assert len(dispatched) == 3

    clock[0] += 1.1  # window elapsed: the next repeat dispatches again
    _stop(handler, USER, CHANNEL)
    assert len(dispatched) == 4
