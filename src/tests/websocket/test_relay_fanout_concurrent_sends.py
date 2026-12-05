"""PERF: WebSocket relay fan-outs must not serialize their bounded sends.

``relay_artifact_op`` / ``relay_sum_op`` used to ``await wait_for(send, 5)``
inside the recipient loop. One slow or hung member therefore stalled the
whole relay for up to five seconds *per connection* (O(N * 5s)) even though
every send carried its own independent timeout. Both relays now collect their
eligible recipients and start all sends together with ``asyncio.gather``.

The dispatcher's live fan-out had a related hot spot: it computed the replay
scope once (``live_scope``) but called ``_event_replay_scope(event)`` again
inside ``_build_dispatch_payload`` for every recipient. The scope is now
passed down so it is derived once per event while single-target callers keep
deriving it as before.

The barrier fake below only opens when *all* recipients have entered the send
path, so a serialized relay cannot pass: the first sender times out at the
barrier before any peer starts, and the relay's ``sent`` count collapses.
"""

from __future__ import annotations

import asyncio
import importlib
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from src.api.websocket import artifacts as art_ws
from src.api.websocket import dispatcher as dispatcher_mod
from src.api.websocket import sum as sum_ws
from src.api.websocket.connection import Connection
from src.api.websocket.session import REPLAY_SCOPE_KEY
from src.core.events.models import Event
from src.core.events.types import EventType, GatewayIntent

ARTIFACT_ID = 991_001
WORKBOOK_ID = 991_002


class _BarrierDispatcher:
    """Send double that releases callers only once all recipients arrive."""

    def __init__(self, connections, expected: int) -> None:
        self._rate_limit_per_minute = 1000
        self._session_manager = SimpleNamespace(
            get_connections_for_users=lambda user_ids: list(connections)
        )
        self._expected = expected
        self._arrived = 0
        self._gate = asyncio.Event()
        self.sent: list[str] = []

    async def _send_to_connection(self, conn, payload) -> bool:
        self.sent.append(conn.connection_id)
        self._arrived += 1
        if self._arrived >= self._expected:
            self._gate.set()
        try:
            await asyncio.wait_for(self._gate.wait(), timeout=1.0)
        except asyncio.TimeoutError:
            # Only reachable when sends were serialized: no peer ever entered.
            return False
        return True


class _Conn:
    def __init__(self, cid: str, uid: int) -> None:
        self.connection_id = cid
        self.user_id = uid
        self.is_selftest = True

    def check_rate_limit(self, limit) -> bool:
        return True


@pytest.mark.asyncio
async def test_artifact_relay_sends_concurrently(monkeypatch) -> None:
    artifact = SimpleNamespace(
        artifact_type="upload",
        server_id=None,
        conversation_id=None,
        author_id=42,
    )
    # Resolve the module object directly: a prior test in a serial (-n 0) run
    # may have dropped the ``src.api`` package attribute, which breaks the
    # string-form monkeypatch resolver even though src.api stays importable.
    api_module = importlib.import_module("src.api")
    monkeypatch.setattr(api_module, "get_db", lambda: object())
    monkeypatch.setattr(
        "src.core.artifacts.repository.get_artifact", lambda db, aid: artifact
    )
    monkeypatch.setattr(
        "src.core.artifacts.capabilities.capability_allows_artifact",
        lambda *a, **k: True,
    )
    from src.api.websocket.handlers.artifacts import ArtifactHandler

    monkeypatch.setattr(
        ArtifactHandler,
        "_has_artifact_access",
        lambda self, conn, artifact, permission="artifact.view": True,
    )

    registry = art_ws.get_artifact_subscription_registry()
    conns = [_Conn(f"art-{i}", 1000 + i) for i in range(4)]
    for conn in conns:
        registry.subscribe(conn.user_id, ARTIFACT_ID, conn.connection_id)
    try:
        dispatcher = _BarrierDispatcher(conns, expected=len(conns))
        sent = await art_ws.relay_artifact_op(
            dispatcher,
            ARTIFACT_ID,
            {"op_type": "edit", "client_id": "tab-a"},
            actor_id=42,
        )
        assert sent == len(conns)
        assert sorted(dispatcher.sent) == sorted(c.connection_id for c in conns)
    finally:
        for conn in conns:
            registry.unsubscribe(conn.user_id, ARTIFACT_ID, conn.connection_id)


@pytest.mark.asyncio
async def test_sum_relay_sends_concurrently(monkeypatch) -> None:
    monkeypatch.setattr(sum_ws, "_capability_allows_sum", lambda: True)
    manager = Mock()
    manager.get_workbook.return_value = {"id": WORKBOOK_ID}
    monkeypatch.setattr(sum_ws, "_get_sum_manager", lambda: manager)

    registry = sum_ws.get_sum_subscription_registry()
    conns = [_Conn(f"sum-{i}", 2000 + i) for i in range(4)]
    for conn in conns:
        registry.subscribe(conn.user_id, WORKBOOK_ID, conn.connection_id)
    try:
        dispatcher = _BarrierDispatcher(conns, expected=len(conns))
        sent = await sum_ws.relay_sum_op(
            dispatcher,
            WORKBOOK_ID,
            {"sheet_id": 5, "client_id": "tab-a"},
            actor_id=42,
        )
        assert sent == len(conns)
        assert sorted(dispatcher.sent) == sorted(c.connection_id for c in conns)
    finally:
        for conn in conns:
            registry.unsubscribe(conn.user_id, WORKBOOK_ID, conn.connection_id)


@pytest.mark.asyncio
async def test_dispatch_event_derives_replay_scope_once_per_fanout(
    monkeypatch, dispatcher, session_manager, mock_websocket
) -> None:
    """The fan-out must reuse the scope computed at dispatch entry."""
    original_scope = dispatcher_mod._event_replay_scope
    calls = {"n": 0}

    def counting_scope(event):
        calls["n"] += 1
        return original_scope(event)

    monkeypatch.setattr(dispatcher_mod, "_event_replay_scope", counting_scope)

    user_ids = [3000, 3001, 3002, 3003]
    sessions = []
    for uid in user_ids:
        conn = Connection(
            websocket=mock_websocket,
            connection_id=f"dispatch-{uid}",
            heartbeat_interval_ms=45000,
        )
        session_manager.add_connection(conn)
        sessions.append(
            session_manager.create_session(
                conn, user_id=uid, intents=GatewayIntent.all_intents()
            )
        )

    # Isolate the dispatcher from unrelated authorization/module boundaries:
    # this test only measures scope derivation, not channel membership.
    # Accept the gate's full fan-out signature (actor + private-thread and
    # channel-existence hints); this test only measures scope derivation.
    dispatcher._live_dispatch_authorized = lambda *args, **kwargs: True
    dispatcher._send_to_connection = AsyncMock(return_value=True)

    event = Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"channel_id": 22, "server_id": 44},
        server_id=44,
        channel_id=22,
    )

    sent = await dispatcher.dispatch_event(event, user_ids)
    assert sent == len(user_ids)
    # One derivation at dispatch entry, not one per recipient inside
    # ``_build_dispatch_payload``.
    assert calls["n"] == 1

    # The already-derived scope still reaches every replay buffer.
    expected_scope = [44, 22]
    for session in sessions:
        replayed = session_manager.get_replay_events(session.session_id, 0)
        assert replayed
        assert replayed[-1][REPLAY_SCOPE_KEY] == expected_scope
