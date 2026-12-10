"""PERF: sub-second TYPING_START bursts dispatch once per (user, channel).

The typing *write* coalescer collapses redundant DB writes, but every
gateway TYPING_START frame still paid the audience threadpool hop (including
the per-frame two-way block lookup on a warm audience), the presence
``start_typing`` threadpool hop (Valkey SADD/EXPIRE every frame) and the
cross-node typing dispatch -- even for byte-identical repeats inside one
second (multi-tab same user, REST+WS dual fire, retries).

A leading-edge per-(user, channel) claim now coalesces those bursts: the
first frame runs the full live-authorized path and dispatches at once;
identical repeats inside the 1s window are suppressed. The window mirrors
the typing-write coalescer, so ordinary client cadence (the first-party
client throttles resends to 3s, well inside the 6s server lease and the 7s
recipient UI expiry) is untouched; only genuine bursts collapse. STOP
forgets the claim, so stop->start always redispatches. Assertions are call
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


def test_typing_burst_dispatches_once_per_window(monkeypatch):
    counts = _counts()
    dispatched = _wire(monkeypatch, counts)
    handler = hp.PresenceHandler(presence_module=_Presence(counts))

    for _ in range(20):
        _start(handler, USER, CHANNEL)

    # Before coalescing every counter was 20 (one full fan-out per frame).
    assert counts["audience"] == 1
    assert counts["blocked"] == 1
    assert counts["start_typing"] == 1
    assert counts["user"] == 1
    typing = [d for t, d, _ in dispatched if t == "TYPING_START"]
    assert len(typing) == 1
    assert typing[0]["username"] == f"user-{USER}"
    stats = handler._typing_dispatch_coalescer.stats()
    assert stats["hits"] == 19
    assert stats["misses"] == 1


def test_typing_stop_releases_the_claim(monkeypatch):
    counts = _counts()
    dispatched = _wire(monkeypatch, counts)
    handler = hp.PresenceHandler(presence_module=_Presence(counts))

    _start(handler, USER, CHANNEL)
    _start(handler, USER, CHANNEL)  # suppressed inside the window
    asyncio.run(
        handler.handle_typing_stop(_conn(USER), {"channel_id": str(CHANNEL)})
    )
    _start(handler, USER, CHANNEL)  # stop cleared the claim: dispatch again

    kinds = [t for t, _d, _ids in dispatched]
    assert kinds.count("TYPING_START") == 2
    assert kinds.count("TYPING_STOP") == 1
    assert counts["stop_typing"] == 1


def test_typing_coalesce_is_per_user_channel_and_expires(monkeypatch):
    counts = _counts()
    dispatched = _wire(monkeypatch, counts)
    handler = hp.PresenceHandler(presence_module=_Presence(counts))
    clock = [1000.0]
    handler._typing_dispatch_coalescer._clock = lambda: clock[0]

    _start(handler, USER, CHANNEL)
    _start(handler, USER, CHANNEL2)  # different channel: not suppressed
    _start(handler, OTHER, CHANNEL)  # different user: not suppressed
    _start(handler, USER, CHANNEL)  # identical repeat: suppressed
    assert len(dispatched) == 3

    clock[0] += 1.1  # window elapsed: the next repeat dispatches again
    _start(handler, USER, CHANNEL)
    assert len(dispatched) == 4


def test_typing_coalescer_unit_boundaries():
    coalescer = hp._TypingDispatchCoalescer(max_entries=2, ttl_seconds=1.0)
    clock = [10.0]
    coalescer._clock = lambda: clock[0]

    assert coalescer.claim(USER, CHANNEL) is True
    assert coalescer.claim(USER, CHANNEL) is False
    # Unparseable ids never suppress a frame.
    assert coalescer.claim("nope", CHANNEL) is True
    assert coalescer.claim(USER, "nope") is True
    # LRU bound holds under distinct keys.
    assert coalescer.claim(1, 1) is True
    assert coalescer.claim(2, 2) is True
    assert coalescer.stats()["size"] == 2
    # forget() releases exactly one key.
    assert coalescer.forget(2, 2) == 1
    assert coalescer.claim(2, 2) is True
