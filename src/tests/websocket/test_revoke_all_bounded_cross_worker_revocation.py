"""Bulk session revoke must publish bounded cross-worker revocations.

``revoke_sessions_bulk`` (the ``/sessions/revoke-all`` path) revoked the rows
and closed only the local worker's sockets. A sibling worker received a single
unbounded ``SECURITY_ALERT``; the receiver caps one remote event at
``_MAX_REMOTE_REVOCATION_SESSIONS`` ids, so sessions past the cap stayed
authenticated server-side. The revoke now publishes chunked, id-bound events
that every worker consumes to close its own sockets.

Two in-process nodes share a recording bus: node A performs the bulk revoke,
node B consumes the recorded envelopes through the real cross-worker subscribe
entry point (``dispatch_remote_event``). No real Valkey and no sleeps.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

import src.core.auth.managers.session.lifecycle as lifecycle_mod
from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.opcodes import GatewayCloseCode
from src.core.events.types import EventType

pytestmark = [pytest.mark.security, pytest.mark.unit]

# Resolve the mixin by capability, not by its spelling.
_BulkMixin = next(
    v
    for v in vars(lifecycle_mod).values()
    if isinstance(v, type) and "revoke_sessions_bulk" in vars(v)
)


class RecordingBus:
    """In-process stand-in for the shared cross-worker event channel."""

    def __init__(self):
        self.envelopes = []

    def publish(self, user_id, action, detail):
        self.envelopes.append(
            {
                "t": EventType.SECURITY_ALERT.value,
                "d": {
                    "user_id": str(user_id),
                    "action": action,
                    "detail": detail,
                },
                "u": [user_id],
                "sw": "node-a",
            }
        )


def _node_a(monkeypatch, bus, owned_ids):
    """Node A: a bulk-revoke manager with a fake DB and a recording bus."""
    monkeypatch.setattr(lifecycle_mod, "invalidate_pattern", lambda *a, **k: None)
    monkeypatch.setattr(
        lifecycle_mod, "close_session_gateway_connections", lambda *a, **k: None
    )
    monkeypatch.setattr(
        "src.core.events.gateway_emit.emit_security_alert",
        lambda uid, action, detail=None: bus.publish(uid, action, detail or {}),
    )
    obj = object.__new__(_BulkMixin)
    obj._db = SimpleNamespace(
        execute=lambda sql, params: SimpleNamespace(rowcount=len(owned_ids)),
        fetch_all=lambda sql, params: [{"id": i} for i in owned_ids],
    )
    obj._log_audit = lambda *a, **k: None
    return obj


def _identified(session_manager, user_id, auth_session_id):
    ws = MagicMock()
    ws.client = SimpleNamespace(host="127.0.0.1")
    ws.headers = {}
    ws.send_json = AsyncMock()
    ws.send_bytes = AsyncMock()
    ws.close = AsyncMock()
    conn = Connection(
        websocket=ws,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(conn)
    session_manager.create_session(conn, user_id=user_id, intents=0)
    conn.auth_session_id = auth_session_id
    return conn, ws


def test_bulk_revoke_publishes_chunked_bounded_events(monkeypatch):
    """Each cross-worker event names the subject and bounded session ids."""
    bus = RecordingBus()
    ids = list(range(1, 301))
    node_a = _node_a(monkeypatch, bus, ids)

    assert node_a.revoke_sessions_bulk(42, ids) == 300

    assert bus.envelopes, "bulk revoke must publish cross-worker events"
    assert all(e["t"] == "SECURITY_ALERT" for e in bus.envelopes)
    assert all(e["u"] == [42] for e in bus.envelopes)
    assert all(e["d"]["user_id"] == "42" for e in bus.envelopes)
    assert all(e["d"]["action"] == "session_revoked" for e in bus.envelopes)
    assert all(e["d"]["detail"]["revoke"] is True for e in bus.envelopes)
    sizes = [len(e["d"]["detail"]["session_ids"]) for e in bus.envelopes]
    assert sizes and max(sizes) <= lifecycle_mod._MAX_BULK_REVOKE_REVOCATION_SESSIONS
    covered = [
        sid for e in bus.envelopes for sid in e["d"]["detail"]["session_ids"]
    ]
    assert sorted(covered) == ids


@pytest.mark.asyncio
async def test_bulk_revoke_closes_sibling_worker_socket(session_manager, monkeypatch):
    """Node A's revoke closes node B's revoked sockets across both chunks."""
    bus = RecordingBus()
    ids = list(range(1, 301))  # ids 1 and 300 land in different chunks
    node_a = _node_a(monkeypatch, bus, ids)
    assert node_a.revoke_sessions_bulk(42, ids) == 300
    assert len(bus.envelopes) == 2

    dispatcher = GatewayDispatcher(session_manager=session_manager)
    _, first_ws = _identified(session_manager, 42, 1)
    _, last_ws = _identified(session_manager, 42, 300)
    _, survivor_ws = _identified(session_manager, 42, 909)
    _, bystander_ws = _identified(session_manager, 43, 303)

    for envelope in bus.envelopes:
        data = dict(envelope["d"])
        data["detail"] = dict(data["detail"])
        # Mirror emit_security_alert's snowflake stringification on the wire.
        data["detail"]["session_ids"] = [
            str(s) for s in data["detail"]["session_ids"]
        ]
        await dispatcher.dispatch_remote_event(envelope["t"], data, envelope["u"])

    for ws in (first_ws, last_ws):
        ws.close.assert_awaited_once()
        assert ws.close.await_args.kwargs["code"] == (
            GatewayCloseCode.AUTHENTICATION_FAILED
        )
    survivor_ws.close.assert_not_awaited()
    bystander_ws.close.assert_not_awaited()
