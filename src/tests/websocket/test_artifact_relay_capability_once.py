"""PERF-38: artifact relay resolves the capability verdict once per event.

The verdict depends only on artifact type + global config, not on the viewer,
so a fan-out must not re-evaluate it per recipient. Per-viewer scope checks
(membership/ownership) and fail-closed denial must remain intact.
"""

import asyncio
from types import SimpleNamespace

import pytest

from src.api.websocket.artifacts import (
    get_artifact_subscription_registry,
    relay_artifact_op,
)

ARTIFACT_ID = 888_888


class _Conn:
    def __init__(self, connection_id, user_id):
        self.connection_id = connection_id
        self.user_id = user_id
        self.is_selftest = True
        self.sent = []

    def check_rate_limit(self, per_minute):
        return True


class _SessionManager:
    def __init__(self, conns):
        self._conns = list(conns)

    def get_connections_for_users(self, user_ids):
        wanted = set(user_ids)
        return [c for c in self._conns if c.user_id in wanted]


class _Dispatcher:
    def __init__(self, conns):
        self._session_manager = _SessionManager(conns)
        self._rate_limit_per_minute = 1000

    async def _send_to_connection(self, conn, payload):
        conn.sent.append(payload)
        return True


@pytest.fixture
def env(monkeypatch):
    registry = get_artifact_subscription_registry()
    # Server-scoped artifact: _has_artifact_access runs require_permission,
    # i.e. a per-viewer membership check that must be preserved.
    artifact = SimpleNamespace(
        artifact_type="upload",
        server_id=7,
        conversation_id=None,
        author_id=99,
        rev=1,
        payload={},
    )
    calls = {"capability": [], "permission": []}

    def _capability(feature_type, config=None):
        calls["capability"].append((feature_type, config))
        return True

    class _Servers:
        def require_permission(self, user_id, server_id, permission):
            calls["permission"].append((user_id, server_id, permission))
            return True

    monkeypatch.setattr("src.api.get_db", lambda: object())
    monkeypatch.setattr(
        "src.core.artifacts.repository.get_artifact", lambda db, aid: artifact
    )
    # Relay's deferred import reads the capabilities module symbol.
    monkeypatch.setattr(
        "src.core.artifacts.capabilities.capability_allows_artifact", _capability
    )
    # Handler import-time binding (defensive; the fix means it stays unused).
    monkeypatch.setattr(
        "src.api.websocket.handlers.artifacts.capability_allows_artifact", _capability
    )
    monkeypatch.setattr("src.api.get_servers", lambda: _Servers())
    monkeypatch.setattr("src.api.get_messaging", lambda: None)
    try:
        yield registry, calls
    finally:
        registry.unsubscribe_all(42)
        registry.unsubscribe_all(7)


def _register(registry, conns):
    for conn in conns:
        registry.subscribe(conn.user_id, ARTIFACT_ID, conn.connection_id)


def test_relay_resolves_capability_once_for_multiple_viewers(env):
    registry, calls = env
    conns = [_Conn("a", 42), _Conn("b", 42), _Conn("c", 7)]
    _register(registry, conns)
    dispatcher = _Dispatcher(conns)

    sent = asyncio.run(
        relay_artifact_op(
            dispatcher, ARTIFACT_ID, {"op_type": "edit"}, actor_id=99, seq=3
        )
    )

    assert sent == 3
    assert all(len(c.sent) == 1 for c in conns)
    # Exactly one verdict for three connections across two viewers.
    assert len(calls["capability"]) == 1
    assert calls["capability"][0][0] == "upload"
    # Per-viewer authorization preserved: one permission check per distinct
    # viewer (42, 7), not per connection.
    assert [c[0] for c in calls["permission"]] == [42, 7]
    assert all(c[1] == 7 and c[2] == "artifact.view" for c in calls["permission"])


def test_relay_capability_denial_fails_closed(monkeypatch, env):
    registry, calls = env

    def _deny(feature_type, config=None):
        calls["capability"].append((feature_type, config))
        return False

    monkeypatch.setattr(
        "src.core.artifacts.capabilities.capability_allows_artifact", _deny
    )
    conns = [_Conn("a", 42), _Conn("b", 7)]
    _register(registry, conns)
    dispatcher = _Dispatcher(conns)

    sent = asyncio.run(
        relay_artifact_op(dispatcher, ARTIFACT_ID, {"op_type": "edit"}, actor_id=99)
    )

    assert sent == 0
    assert all(c.sent == [] for c in conns)
    # One event-wide verdict; no per-viewer permission work after denial.
    assert len(calls["capability"]) == 1
    assert calls["permission"] == []
