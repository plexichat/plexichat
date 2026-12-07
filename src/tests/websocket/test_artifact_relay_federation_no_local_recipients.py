"""Federation forwarding must not depend on local relay recipients.

``relay_artifact_op`` used to return early when it had no local socket to
send to (the actor's only connection is excluded from its own relay, or every
subscriber is connected to a sibling worker). The PlexiJoin forward hook sat
*after* those early returns, so cross-instance collaborators silently missed
live artifact ops whenever no local recipient happened to exist -- including
the common single-tab edit. Local fan-out is best-effort; forwarding to
federated peers is not conditional on it.

Assertions are scalar/attribute checks against in-process doubles: no real
database, no network, no Valkey.
"""

import asyncio
from types import SimpleNamespace

import pytest

from src.api.websocket.artifacts import (
    get_artifact_subscription_registry,
    relay_artifact_op,
)

ARTIFACT_ID = 888_888


class _FakeConnection:
    def __init__(self, connection_id, user_id):
        self.connection_id = connection_id
        self.user_id = user_id
        self.is_selftest = True
        self.sent = []

    def check_rate_limit(self, per_minute):
        return True


class _FakeSessionManager:
    def __init__(self, connections):
        self._connections = list(connections)

    def get_connections_for_users(self, user_ids):
        wanted = set(user_ids)
        return [c for c in self._connections if c.user_id in wanted]


class _FakeDispatcher:
    def __init__(self, connections):
        self._session_manager = _FakeSessionManager(connections)
        self._rate_limit_per_minute = 1000

    async def _send_to_connection(self, conn, payload):
        conn.sent.append(payload)
        return True


class _RecordingBridge:
    """Stand-in for FederationArtifactBridge that records forward calls."""

    def __init__(self):
        self.calls = []

    def forward_artifact_op(self, artifact_id, op, actor_id, server_id=None):
        self.calls.append((artifact_id, op, actor_id, server_id))


@pytest.fixture
def relay_env(monkeypatch):
    from src.core.artifacts import federation as federation_module

    registry = get_artifact_subscription_registry()
    artifact = SimpleNamespace(
        artifact_type="upload",
        server_id=55,
        conversation_id=None,
        author_id=42,
    )
    monkeypatch.setattr("src.api.get_db", lambda: object())
    monkeypatch.setattr(
        "src.core.artifacts.repository.get_artifact", lambda db, aid: artifact
    )
    monkeypatch.setattr(
        "src.core.artifacts.capabilities.capability_allows_artifact",
        lambda *a, **k: True,
    )
    # Access is exercised by test_artifact_relay_multitab; keep this file
    # focused on whether forwarding happens at all.
    from src.api.websocket.handlers.artifacts import ArtifactHandler

    monkeypatch.setattr(
        ArtifactHandler,
        "_has_artifact_access",
        lambda self, conn, artifact, permission="artifact.view": True,
    )

    bridge = _RecordingBridge()
    previous = federation_module.get_artifact_federation_bridge()
    federation_module.set_artifact_federation_bridge(bridge)
    try:
        yield bridge
    finally:
        federation_module.set_artifact_federation_bridge(previous)
        registry.unsubscribe_all(42)
        registry.unsubscribe_all(7)


def _register(registry, conns):
    for conn in conns:
        registry.subscribe(conn.user_id, ARTIFACT_ID, conn.connection_id)


def test_forwards_when_actor_is_the_only_local_connection(relay_env):
    """Single-tab actor: the excluded connection leaves zero local recipients."""
    registry = get_artifact_subscription_registry()
    conn_a = _FakeConnection("conn-a", user_id=42)
    _register(registry, [conn_a])
    dispatcher = _FakeDispatcher([conn_a])
    op = {"op_type": "edit", "client_id": "tab-a"}

    sent = asyncio.run(
        relay_artifact_op(
            dispatcher,
            ARTIFACT_ID,
            op,
            actor_id=42,
            exclude_connection_id="conn-a",
        )
    )

    assert sent == 0
    assert conn_a.sent == []
    assert relay_env.calls == [(ARTIFACT_ID, op, 42, 55)]


def test_forwards_when_no_local_subscribers_exist(relay_env):
    """No local subscription at all must still reach federated peers."""
    dispatcher = _FakeDispatcher([])
    op = {"op_type": "stroke"}

    sent = asyncio.run(relay_artifact_op(dispatcher, ARTIFACT_ID, op, actor_id=42))

    assert sent == 0
    assert relay_env.calls == [(ARTIFACT_ID, op, 42, 55)]


def test_forwards_once_alongside_a_successful_local_relay(relay_env):
    """A peer tab receiving locally must not suppress or duplicate forwarding."""
    registry = get_artifact_subscription_registry()
    conn_a = _FakeConnection("conn-a", user_id=42)
    conn_c = _FakeConnection("conn-c", user_id=7)
    _register(registry, [conn_a, conn_c])
    dispatcher = _FakeDispatcher([conn_a, conn_c])
    op = {"op_type": "edit", "client_id": "tab-a"}

    sent = asyncio.run(
        relay_artifact_op(
            dispatcher,
            ARTIFACT_ID,
            op,
            actor_id=42,
            exclude_connection_id="conn-a",
        )
    )

    assert sent == 1
    assert len(conn_c.sent) == 1
    assert len(relay_env.calls) == 1


def test_inbound_relay_never_forwards_back(relay_env):
    """Already-federated inbound ops pass forward_to_federation=False."""
    dispatcher = _FakeDispatcher([])

    sent = asyncio.run(
        relay_artifact_op(
            dispatcher,
            ARTIFACT_ID,
            {"op_type": "edit"},
            actor_id=42,
            forward_to_federation=False,
        )
    )

    assert sent == 0
    assert relay_env.calls == []
