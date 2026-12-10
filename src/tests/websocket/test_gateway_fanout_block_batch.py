"""Fan-out two-way block re-checks are resolved once, not per recipient.

``_live_dispatch_authorized`` re-checks two-way blocks at the LIVE delivery
boundary for every frame carrying an actor. That check used to call the
uncached ``is_blocked_by_either`` per recipient, so a 200-socket guild typing
or message fan-out issued 200 identical-shape DB queries. The block sets are
per user, so one bulk lookup for the actor and every recipient answers every
pair. These tests pin the batch (one call, no pairwise calls), the exact
verdict for both block directions, and the fallback to the pairwise path when
the bulk authority is unavailable or malformed.
"""

from typing import cast

import pytest

from src.api.websocket.connection import Connection, ConnectionState
from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.intents import ALL_INTENTS
from src.api.websocket.session import SessionManager
from src.core.events.models import Event
from src.core.events.types import EventType

ACTOR = 7
RECIPIENTS = [100, 101, 102, 103, 104, 105]


class _WebSocket:
    """Minimal transport: records accepted frames, never blocks."""

    def __init__(self):
        self.frames = []

    async def send_json(self, data):
        self.frames.append(data)

    async def send_bytes(self, data):  # pragma: no cover - uncompressed only
        self.frames.append(data)

    async def close(self, code=1000, reason=""):
        pass


class _FanoutSessionManager:
    """Registry stub: one connection per user, no replay persistence."""

    worker_id = None

    def __init__(self, connections):
        self._connections = connections

    def get_connections_for_users(self, user_ids):
        return list(self._connections)

    def record_event(self, session_id, event, **kwargs):
        pass


class _BlockAuthority:
    """Relationship authority with both the bulk and the pairwise entry point."""

    def __init__(self, blocked, *, bulk_raises=False, bulk_result=None):
        self.blocked = blocked
        self.bulk_raises = bulk_raises
        self.bulk_result = bulk_result
        self.bulk_calls = []
        self.pair_calls = []

    def get_all_blocked_ids_bulk(self, user_ids):
        self.bulk_calls.append(list(user_ids))
        if self.bulk_raises:
            raise RuntimeError("block store unavailable")
        if self.bulk_result is not None:
            return self.bulk_result
        return {uid: sorted(self.blocked.get(uid, ())) for uid in user_ids}

    def is_blocked_by_either(self, user_id, other_id):
        self.pair_calls.append((user_id, other_id))
        return other_id in self.blocked.get(user_id, ()) or user_id in self.blocked.get(
            other_id, ()
        )


def _connection(name, user_id):
    conn = Connection(websocket=_WebSocket(), connection_id=name, intents=ALL_INTENTS)
    conn.state = ConnectionState.READY
    conn.user_id = user_id
    conn.is_selftest = True
    return conn


def _dispatcher(user_ids):
    connections = [_connection(f"c{uid}", uid) for uid in user_ids]
    return GatewayDispatcher(
        cast(SessionManager, _FanoutSessionManager(connections))
    ), connections


def _typing_event():
    return Event(
        event_type=EventType.TYPING_START,
        data={"channel_id": "321", "user_id": str(ACTOR), "username": "typist"},
    )


def _sent(conn):
    return len(conn.websocket.frames)


@pytest.mark.asyncio
async def test_fanout_resolves_block_sets_once(monkeypatch):
    dispatcher, connections = _dispatcher(RECIPIENTS)
    # One block in each direction: 102 blocked the actor, 104 was blocked by it.
    authority = _BlockAuthority({102: {ACTOR}, ACTOR: {104}})
    monkeypatch.setattr("src.api.get_relationships", lambda: authority)

    sent = await dispatcher.dispatch_event(_typing_event(), RECIPIENTS)

    assert sent == len(RECIPIENTS) - 2
    assert authority.bulk_calls == [[ACTOR, *sorted(RECIPIENTS)]]
    assert authority.pair_calls == []
    for conn in connections:
        expected = 0 if conn.user_id in (102, 104) else 1
        assert _sent(conn) == expected, conn.user_id


@pytest.mark.asyncio
async def test_fanout_bulk_failure_falls_back_to_pairwise(monkeypatch):
    dispatcher, connections = _dispatcher(RECIPIENTS)
    authority = _BlockAuthority({101: {ACTOR}}, bulk_raises=True)
    monkeypatch.setattr("src.api.get_relationships", lambda: authority)

    sent = await dispatcher.dispatch_event(_typing_event(), RECIPIENTS)

    assert sent == len(RECIPIENTS) - 1
    assert len(authority.bulk_calls) == 1
    # The pairwise fallback still covers every recipient, and only the blocked
    # one is withheld.
    assert authority.pair_calls == [(uid, ACTOR) for uid in RECIPIENTS]
    blocked = [c for c in connections if c.user_id == 101][0]
    assert _sent(blocked) == 0


@pytest.mark.asyncio
async def test_fanout_malformed_bulk_falls_back_to_pairwise(monkeypatch):
    dispatcher, _ = _dispatcher(RECIPIENTS)
    # A mapping that cannot prove the pair (missing keys / non-int members)
    # must never be trusted as "nobody is blocked".
    authority = _BlockAuthority(
        {102: {ACTOR}},
        bulk_result={ACTOR: ["102"]},
    )
    monkeypatch.setattr("src.api.get_relationships", lambda: authority)

    sent = await dispatcher.dispatch_event(_typing_event(), RECIPIENTS)

    assert sent == len(RECIPIENTS) - 1
    assert authority.pair_calls == [(uid, ACTOR) for uid in RECIPIENTS]
