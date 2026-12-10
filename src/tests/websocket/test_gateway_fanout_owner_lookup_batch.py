"""Owner-scoped gateway fan-out resolves all recipient owners in one trip.

``dispatch_event`` used to call ``_connection_owner_is_local`` per recipient,
issuing one blocking ``HGET conn:<id>:info worker`` for every socket before any
frame was sent. The owner lookup is viewer-independent, so it is now batched
into a single Lua script call while preserving the same send/withhold verdicts
and the at-least-once fallback when an owner cannot be proven.

Every assertion is scalar/attribute based; no real Valkey and no sleeps.
"""

from __future__ import annotations

import asyncio

import pytest

import src.core.database as database_module
from src.api.websocket import dispatcher as dispatcher_module
from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.session import connection_info_key
from src.core.events.models import Event
from src.core.events.types import EventType

pytestmark = pytest.mark.unit


class _Conn:
    def __init__(self, connection_id: str, user_id: int) -> None:
        self.connection_id = connection_id
        self.user_id = user_id
        self.intents = (1 << 30) - 1
        self.is_authenticated = True
        self.is_selftest = True
        self.session_id = None
        self.sequence = 0
        self.sent = []

    def check_rate_limit(self, _limit: int) -> bool:
        return True

    def increment_sequence(self) -> int:
        self.sequence += 1
        return self.sequence

    async def send_json(self, payload) -> bool:
        self.sent.append(payload)
        return True


class _Sessions:
    worker_id = "worker-A"

    def __init__(self, connections) -> None:
        self._connections = list(connections)

    def get_connections_for_users(self, _user_ids):
        return list(self._connections)


class _BatchingValkey:
    """Records the single batch call and refuses any per-key hget."""

    def __init__(self, owners) -> None:
        self.owners = owners
        self.scripts = []
        self.keysets = []
        self.hget_calls = []

    def eval_lua(self, script, keys=None, args=None):
        self.scripts.append(script)
        self.keysets.append(list(keys or []))
        return [self.owners.get(key, False) for key in keys or []]

    def hget(self, key, field):
        self.hget_calls.append((key, field))
        raise AssertionError("fan-out must not issue a per-recipient HGET")


def _wire(monkeypatch, connections, client):
    monkeypatch.setattr(
        dispatcher_module, "filter_event_by_intents", lambda event, intents: True
    )
    monkeypatch.setattr(
        GatewayDispatcher,
        "_live_dispatch_authorized",
        staticmethod(lambda *args, **kwargs: True),
    )
    monkeypatch.setattr(database_module, "valkey_available", lambda: True)
    monkeypatch.setattr(database_module, "get_valkey_client", lambda: client)
    dispatcher = GatewayDispatcher(
        session_manager=_Sessions(connections), rate_limit_per_minute=1000
    )
    monkeypatch.setattr(
        dispatcher,
        "_build_dispatch_payload",
        lambda conn, event, **kwargs: {"t": event.event_type.value},
    )
    return dispatcher


def _event() -> Event:
    return Event(
        event_type=EventType.PRESENCE_UPDATE,
        data={"user_id": "7001", "status": "online"},
    )


def test_owner_lookup_is_one_batch_call_for_whole_fanout(monkeypatch):
    conns = [_Conn(f"conn-{i}", 7001) for i in range(25)]
    owners = {connection_info_key(c.connection_id): b"worker-A" for c in conns}
    client = _BatchingValkey(owners)
    dispatcher = _wire(monkeypatch, conns, client)

    sent = asyncio.run(dispatcher.dispatch_event(_event(), [7001]))

    assert sent == 25
    assert all(len(c.sent) == 1 for c in conns)
    # One script for all 25 recipients, zero per-recipient HGETs.
    assert len(client.scripts) == 1
    assert len(client.keysets[0]) == 25
    assert client.hget_calls == []


def test_batch_owner_lookup_still_drops_sibling_owned_sockets(monkeypatch):
    mine = _Conn("conn-A", 7001)
    sibling = _Conn("conn-B", 7001)
    client = _BatchingValkey(
        {
            connection_info_key("conn-A"): b"worker-A",
            connection_info_key("conn-B"): b"worker-B",
        }
    )
    dispatcher = _wire(monkeypatch, [mine, sibling], client)

    sent = asyncio.run(dispatcher.dispatch_event(_event(), [7001]))

    assert sent == 1
    assert len(mine.sent) == 1
    assert len(sibling.sent) == 0


def test_missing_owner_verdict_falls_back_to_local_delivery(monkeypatch):
    first = _Conn("conn-A", 7001)
    second = _Conn("conn-B", 7001)
    client = _BatchingValkey({})
    dispatcher = _wire(monkeypatch, [first, second], client)

    sent = asyncio.run(dispatcher.dispatch_event(_event(), [7001]))

    assert sent == 2
    assert len(first.sent) == 1
    assert len(second.sent) == 1
