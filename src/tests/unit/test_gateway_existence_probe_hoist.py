"""Focused regression for the one-per-fan-out channel-existence probe.

Assertions are scalar (call counts, delivered frame counts, sequence ids and
verdicts) so the test cannot flake on a busy CI worker.
"""

from typing import cast
from unittest.mock import AsyncMock

import pytest

from src.api.websocket.connection import Connection, ConnectionState
from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.intents import ALL_INTENTS
from src.api.websocket.session import SessionManager
from src.core.events.models import Event
from src.core.events.types import EventType


CHANNEL_ID = 555
SERVER_ID = 77
USER_IDS = [1000 + i for i in range(12)]


class _Servers:
    def __init__(self, exists: bool):
        self.exists = exists
        self.existence_calls = []
        self.view_calls = []

    def channel_exists(self, channel_id):
        self.existence_calls.append(channel_id)
        return self.exists

    def get_channel(self, channel_id, user_id):
        self.view_calls.append((channel_id, user_id))
        return True


class _SessionManager:
    def __init__(self, connections):
        self._connections = connections

    def get_connections_for_users(self, user_ids):
        return list(self._connections)

    def record_event(self, session_id, event, authz_scope=None):
        pass


def _connection(name, user_id):
    conn = Connection(
        websocket=AsyncMock(),
        connection_id=name,
        intents=ALL_INTENTS,
    )
    conn.state = ConnectionState.READY
    conn.user_id = user_id
    conn.is_selftest = True
    return conn


def _event():
    return Event(
        event_type=EventType.MESSAGE_CREATE,
        data={"message_id": 900},
        server_id=SERVER_ID,
        channel_id=CHANNEL_ID,
    )


def _wire_audience(monkeypatch, servers):
    import src.api as api

    monkeypatch.setattr(api, "get_servers", lambda: servers, raising=True)
    monkeypatch.setattr(api, "get_messaging", lambda: None, raising=True)
    connections = [_connection(f"c{i}", uid) for i, uid in enumerate(USER_IDS)]
    dispatcher = GatewayDispatcher(cast(SessionManager, _SessionManager(connections)))
    return connections, dispatcher


@pytest.mark.asyncio
async def test_existence_probe_resolved_once_but_view_gate_per_recipient(monkeypatch):
    servers = _Servers(exists=True)
    connections, dispatcher = _wire_audience(monkeypatch, servers)

    sent = await dispatcher.dispatch_event(_event(), list(USER_IDS))

    assert sent == len(USER_IDS)
    # One membership-agnostic probe for the whole fan-out, not one per socket.
    assert servers.existence_calls == [CHANNEL_ID]
    # The viewer-specific permission gate still runs for every recipient.
    assert len(servers.view_calls) == len(USER_IDS)
    assert {uid for _, uid in servers.view_calls} == set(USER_IDS)
    for conn in connections:
        frames = [call.args[0] for call in conn.websocket.send_json.await_args_list]
        assert len(frames) == 1
        assert frames[0]["op"] == 0
        assert frames[0]["t"] == "MESSAGE_CREATE"
        assert frames[0]["s"] == 1


@pytest.mark.asyncio
async def test_missing_channel_keeps_fallback_and_skips_view_probes(monkeypatch):
    servers = _Servers(exists=False)
    connections, dispatcher = _wire_audience(monkeypatch, servers)

    sent = await dispatcher.dispatch_event(_event(), list(USER_IDS))

    # "No such channel" is NOT a verified viewer denial: the gate keeps its
    # established fallback policy and still delivers, but does no per-viewer
    # permission work. The hoist preserves both facts.
    assert sent == len(USER_IDS)
    assert servers.existence_calls == [CHANNEL_ID]
    assert servers.view_calls == []
    for conn in connections:
        frames = [call.args[0] for call in conn.websocket.send_json.await_args_list]
        assert len(frames) == 1
        assert frames[0]["t"] == "MESSAGE_CREATE"


@pytest.mark.asyncio
async def test_scope_less_event_never_probes_channel_existence(monkeypatch):
    servers = _Servers(exists=True)
    connections, dispatcher = _wire_audience(monkeypatch, servers)

    event = Event(
        event_type=EventType.PRESENCE_UPDATE,
        data={"user_id": 42, "status": "online"},
    )
    sent = await dispatcher.dispatch_event(event, list(USER_IDS))

    assert sent == len(USER_IDS)
    assert servers.existence_calls == []
    assert servers.view_calls == []
