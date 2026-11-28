"""Device revocation must close already-open sockets on sibling workers.

Before the fix, ``revoke_device`` / ``untrust_device`` revoked the sessions and
closed only the *local* worker's sockets -- a dispatcher knows only the sockets
in its own process. A socket authenticated on a sibling worker stayed usable
until its own per-socket re-check/expiry. The revocation now publishes a bounded
``SECURITY_ALERT`` that every worker consumes to close the exact revoked
sessions server-side.

Two in-process nodes share a recording bus: node A performs the revocation,
node B consumes the recorded envelope through the real cross-worker subscribe
entry point (``dispatch_remote_event``). No real Valkey and no sleeps.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

import src.core.auth.managers.device as device_mod
from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.opcodes import GatewayCloseCode
from src.core.events.types import EventType

pytestmark = [pytest.mark.security, pytest.mark.unit]

# Resolve the mixin by capability so the test does not depend on its spelling.
_DeviceMixin = getattr(device_mod, "DeviceMixin", None) or next(
    v
    for v in vars(device_mod).values()
    if isinstance(v, type) and "revoke_device" in vars(v)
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
    """Node A: a device manager with a fake DB and a recording event bus."""
    monkeypatch.setattr(device_mod, "invalidate_pattern", lambda *a, **k: None)
    monkeypatch.setattr(
        device_mod, "close_session_gateway_connections", lambda *a, **k: None
    )
    monkeypatch.setattr(
        "src.core.events.gateway_emit.emit_security_alert",
        lambda uid, action, detail=None: bus.publish(uid, action, detail or {}),
    )
    obj = object.__new__(_DeviceMixin)
    obj._db = SimpleNamespace(
        execute=lambda sql, params: SimpleNamespace(rowcount=1),
        fetch_all=lambda sql, params: [{"id": i} for i in owned_ids],
        fetch_one=lambda sql, params: None,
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
    # Bound from the verified TokenInfo.session_id at IDENTIFY/RESUME.
    conn.auth_session_id = auth_session_id
    return conn, ws


def test_device_revoke_publishes_bounded_revocation_event(monkeypatch):
    """The cross-worker event names the subject and bounded session ids."""
    bus = RecordingBus()
    node_a = _node_a(monkeypatch, bus, list(range(1, 301)))

    assert node_a.revoke_device(42, 7) is True

    assert bus.envelopes, "device revoke must publish a cross-worker event"
    assert all(e["t"] == "SECURITY_ALERT" for e in bus.envelopes)
    assert all(e["u"] == [42] for e in bus.envelopes)
    assert all(e["d"]["user_id"] == "42" for e in bus.envelopes)
    assert all(e["d"]["action"] == "session_revoked" for e in bus.envelopes)
    assert all(e["d"]["detail"]["revoke"] is True for e in bus.envelopes)
    sizes = [len(e["d"]["detail"]["session_ids"]) for e in bus.envelopes]
    assert sizes and max(sizes) <= device_mod._MAX_DEVICE_REVOCATION_SESSIONS
    covered = [
        sid for e in bus.envelopes for sid in e["d"]["detail"]["session_ids"]
    ]
    assert sorted(covered) == list(range(1, 301))


@pytest.mark.asyncio
async def test_device_revoke_closes_sibling_worker_socket(
    session_manager, monkeypatch
):
    """Node A's revoke closes node B's already-open revoked sockets only."""
    bus = RecordingBus()
    node_a = _node_a(monkeypatch, bus, [101, 202])
    assert node_a.revoke_device(42, 7) is True
    assert len(bus.envelopes) == 1

    # Node B: the receiving worker, with four already-authenticated sockets.
    dispatcher = GatewayDispatcher(session_manager=session_manager)
    _, revoked_ws = _identified(session_manager, 42, 101)
    _, revoked_ws_2 = _identified(session_manager, 42, 202)
    _, other_session_ws = _identified(session_manager, 42, 909)
    _, other_user_ws = _identified(session_manager, 43, 303)

    envelope = dict(bus.envelopes[0])
    envelope["d"] = dict(envelope["d"])
    envelope["d"]["detail"] = dict(envelope["d"]["detail"])
    # Mirrors emit_security_alert's snowflake stringification on the wire.
    envelope["d"]["detail"]["session_ids"] = [
        str(s) for s in envelope["d"]["detail"]["session_ids"]
    ]

    await dispatcher.dispatch_remote_event(
        envelope["t"], envelope["d"], envelope["u"]
    )

    for ws in (revoked_ws, revoked_ws_2):
        ws.close.assert_awaited_once()
        assert ws.close.await_args.kwargs["code"] == (
            GatewayCloseCode.AUTHENTICATION_FAILED
        )
    # A still-valid session on the same user and a bystander stay open.
    other_session_ws.close.assert_not_awaited()
    other_user_ws.close.assert_not_awaited()
