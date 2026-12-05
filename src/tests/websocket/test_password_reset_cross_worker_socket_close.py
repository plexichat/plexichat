"""Password reset must close already-open sockets on sibling workers.

A password reset revokes every auth session server-side and closes the local
worker's sockets, but a dispatcher only knows sockets in its own process. Before
the fix the reset published no cross-worker event, so a socket authenticated on
a sibling worker stayed usable with the old credential until its own per-socket
re-check/expiry. An intentional password change already publishes a recognised
``SECURITY_ALERT``; the reset path now does too, naming the exact revoked
sessions in a bounded payload.

Two in-process nodes share a recording bus: node A performs the reset, node B
consumes the recorded envelope through the real cross-worker entry point
(``dispatch_remote_event``). No real Valkey and no sleeps.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

import src.core.auth.managers.password as password_mod
from src.api.websocket.connection import Connection
from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.opcodes import GatewayCloseCode
from src.core.events.types import EventType

pytestmark = [pytest.mark.security, pytest.mark.unit]

# Resolve the mixin by capability so the test does not depend on its spelling.
_PasswordMixin = getattr(password_mod, "PasswordMixin", None) or next(
    v
    for v in vars(password_mod).values()
    if isinstance(v, type) and "reset_password" in vars(v)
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
    """Node A: a password manager with a fake DB and a recording event bus."""
    local_closes = []
    monkeypatch.setattr(password_mod, "invalidate_pattern", lambda *a, **k: None)
    monkeypatch.setattr(
        password_mod,
        "close_user_gateway_connections",
        lambda uid, reason="": local_closes.append(uid),
    )
    monkeypatch.setattr(
        password_mod,
        "parse_token",
        lambda t: {"token_type": "email", "id": 1, "secret": "secret"},
    )
    monkeypatch.setattr(password_mod, "verify_token_hash", lambda s, h: True)
    monkeypatch.setattr(password_mod, "is_expired", lambda exp, now: False)
    monkeypatch.setattr(
        password_mod,
        "validate_pwd",
        lambda p: SimpleNamespace(valid=True, issues=[]),
    )
    monkeypatch.setattr(
        "src.core.events.gateway_emit.emit_security_alert",
        lambda uid, action, detail=None: bus.publish(uid, action, detail or {}),
    )
    obj = object.__new__(_PasswordMixin)
    obj._db = SimpleNamespace(
        begin_transaction=lambda: None,
        commit=lambda: None,
        rollback=lambda: None,
        execute=lambda sql, params: SimpleNamespace(rowcount=1),
        fetch_all=lambda sql, params: [{"id": i} for i in owned_ids],
        fetch_one=lambda sql, params: {
            "id": 1,
            "user_id": 42,
            "token_hash": "h",
            "token_type": "reset_password",
            "used": 0,
            "expires_at": 10_000,
        },
    )
    obj._ensure_trusted_device_columns = lambda: None
    obj._get_timestamp = lambda: 1000
    obj.crypto = SimpleNamespace(hash_password=lambda p: "newhash")
    obj._log_audit = lambda *a, **k: None
    return obj, local_closes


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


def test_password_reset_publishes_bounded_revocation_event(monkeypatch):
    """The cross-worker event names the subject and bounded session ids."""
    bus = RecordingBus()
    node_a, local_closes = _node_a(monkeypatch, bus, list(range(1, 301)))

    assert node_a.reset_password("token", "NewPass123!") is True

    # The local worker still closes its own sockets...
    assert local_closes == [42]
    # ...and the sibling workers get a bounded, targeted revocation.
    assert bus.envelopes, "password reset must publish a cross-worker event"
    assert all(e["t"] == "SECURITY_ALERT" for e in bus.envelopes)
    assert all(e["u"] == [42] for e in bus.envelopes)
    assert all(e["d"]["user_id"] == "42" for e in bus.envelopes)
    assert all(e["d"]["action"] == "session_revoked" for e in bus.envelopes)
    assert all(e["d"]["detail"]["revoke"] is True for e in bus.envelopes)
    sizes = [len(e["d"]["detail"]["session_ids"]) for e in bus.envelopes]
    assert sizes and max(sizes) <= password_mod._MAX_PASSWORD_RESET_REVOCATION_SESSIONS
    covered = [sid for e in bus.envelopes for sid in e["d"]["detail"]["session_ids"]]
    assert sorted(covered) == list(range(1, 301))


@pytest.mark.asyncio
async def test_password_reset_closes_sibling_worker_socket(
    session_manager, monkeypatch
):
    """Node A's reset closes node B's already-open revoked sockets only."""
    bus = RecordingBus()
    node_a, _ = _node_a(monkeypatch, bus, [101, 202])
    assert node_a.reset_password("token", "NewPass123!") is True
    assert len(bus.envelopes) == 1
    assert bus.envelopes[0]["d"]["detail"]["session_ids"] == [101, 202]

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

    await dispatcher.dispatch_remote_event(envelope["t"], envelope["d"], envelope["u"])

    for ws in (revoked_ws, revoked_ws_2):
        ws.close.assert_awaited_once()
        assert ws.close.await_args.kwargs["code"] == (
            GatewayCloseCode.AUTHENTICATION_FAILED
        )
    # A session created after the reset and a bystander stay open.
    other_session_ws.close.assert_not_awaited()
    other_user_ws.close.assert_not_awaited()
