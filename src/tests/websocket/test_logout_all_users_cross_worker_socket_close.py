"""Site-wide admin logout must close sockets on sibling workers.

``logout_all_users`` revokes every auth session server-side and the admin route
closes only the local worker's sockets. Before the fix no cross-worker event
was published, so an already-open socket on a sibling worker stayed
authenticated until its own per-socket re-check/expiry. The purge now publishes
bounded ``SECURITY_ALERT`` events naming the exact revoked session ids, which
every worker consumes to close its matching sockets server-side.

Two in-process nodes share a recording bus: node A performs the purge, node B
consumes the recorded envelopes through the real cross-worker entry point
(``dispatch_remote_event``). No real Valkey and no sleeps.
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

# Resolve the mixin by capability so the test does not depend on its spelling.
_LifecycleMixin = getattr(lifecycle_mod, "LifecycleMixin", None) or next(
    v
    for v in vars(lifecycle_mod).values()
    if isinstance(v, type) and "logout_all_users" in vars(v)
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


def _node_a(monkeypatch, bus, by_user):
    """Node A: a lifecycle mixin with a fake DB and a recording event bus."""
    monkeypatch.setattr(lifecycle_mod, "invalidate_pattern", lambda *a, **k: None)
    monkeypatch.setattr(
        "src.core.events.gateway_emit.emit_security_alert",
        lambda uid, action, detail=None: bus.publish(uid, action, detail or {}),
    )
    # Deliberately interleave users so grouping by authoritative user_id is
    # exercised rather than relying on row order.
    rows = []
    max_len = max((len(v) for v in by_user.values()), default=0)
    for i in range(max_len):
        for uid, sids in by_user.items():
            if i < len(sids):
                rows.append({"user_id": uid, "id": sids[i]})

    obj = object.__new__(_LifecycleMixin)

    def _execute(sql, params=None):
        return SimpleNamespace(rowcount=1)

    obj._db = SimpleNamespace(
        execute=_execute,
        fetch_all=lambda sql, params=None: rows,
    )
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


def test_logout_all_users_publishes_bounded_revocation_events(monkeypatch):
    """The purge emits bounded, per-user events with exact session ids."""
    bus = RecordingBus()
    by_user = {42: list(range(1, 301)), 43: [9001, 9002]}
    node_a = _node_a(monkeypatch, bus, by_user)

    assert node_a.logout_all_users() == 1

    assert bus.envelopes, "site-wide logout must publish cross-worker events"
    assert all(e["t"] == "SECURITY_ALERT" for e in bus.envelopes)
    assert all(e["d"]["action"] == "session_revoked" for e in bus.envelopes)
    assert all(e["d"]["detail"]["revoke"] is True for e in bus.envelopes)
    sizes = [len(e["d"]["detail"]["session_ids"]) for e in bus.envelopes]
    assert (
        sizes and max(sizes) <= lifecycle_mod._MAX_LOGOUT_ALL_USERS_REVOCATION_SESSIONS
    )
    # Audience and authoritative subject agree per event; no bystander widened.
    for e in bus.envelopes:
        assert e["u"] == [int(e["d"]["user_id"])]
    for uid, expected in by_user.items():
        covered = [
            sid
            for e in bus.envelopes
            if int(e["d"]["user_id"]) == uid
            for sid in e["d"]["detail"]["session_ids"]
        ]
        assert sorted(covered) == sorted(expected)


@pytest.mark.asyncio
async def test_logout_all_users_closes_sibling_worker_sockets(
    session_manager, monkeypatch
):
    """Node A's purge closes node B's revoked sockets, and only those."""
    bus = RecordingBus()
    node_a = _node_a(monkeypatch, bus, {42: [101, 202], 43: [303]})
    assert node_a.logout_all_users() == 1
    assert len(bus.envelopes) == 2

    dispatcher = GatewayDispatcher(session_manager=session_manager)
    _, revoked_1 = _identified(session_manager, 42, 101)
    _, revoked_2 = _identified(session_manager, 42, 202)
    _, revoked_other_user = _identified(session_manager, 43, 303)
    _, other_session_ws = _identified(session_manager, 42, 909)
    _, other_user_ws = _identified(session_manager, 44, 303)

    for envelope in bus.envelopes:
        envelope = dict(envelope)
        envelope["d"] = dict(envelope["d"])
        envelope["d"]["detail"] = dict(envelope["d"]["detail"])
        envelope["d"]["detail"]["session_ids"] = [
            str(s) for s in envelope["d"]["detail"]["session_ids"]
        ]
        await dispatcher.dispatch_remote_event(
            envelope["t"], envelope["d"], envelope["u"]
        )

    for ws in (revoked_1, revoked_2, revoked_other_user):
        ws.close.assert_awaited_once()
        assert ws.close.await_args.kwargs["code"] == (
            GatewayCloseCode.AUTHENTICATION_FAILED
        )
    # Sessions not named by the authoritative purge stay open.
    other_session_ws.close.assert_not_awaited()
    other_user_ws.close.assert_not_awaited()
