"""Owner-scoped gateway fan-out across workers.

The dispatcher used to select recipients solely from the process-local
connection registry while the same event was also published on the shared
cross-worker bus. A socket present in more than one worker's local registry
(cross-worker resume / hydration) was then delivered to by each worker, so
one client saw the frame twice. Local delivery is now restricted to the
worker that owns the connection, with an at-least-once fallback when the
shared record cannot prove ownership.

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


class _Valkey:
    def __init__(self, owners=None, boom: bool = False) -> None:
        self.owners = owners or {}
        self.boom = boom
        self.keys = []

    def hget(self, key, field):
        self.keys.append((str(key), str(field)))
        if self.boom:
            raise RuntimeError("broker error")
        return self.owners.get(str(key))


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


def test_sibling_owned_socket_is_not_delivered_locally(monkeypatch):
    mine = _Conn("conn-A", 7001)
    sibling = _Conn("conn-B", 7001)
    client = _Valkey(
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
    assert (connection_info_key("conn-B"), "worker") in client.keys


def test_cross_worker_replay_is_owner_scoped(monkeypatch):
    mine = _Conn("conn-A", 7001)
    sibling = _Conn("conn-B", 7001)
    client = _Valkey(
        {
            connection_info_key("conn-A"): "worker-A",
            connection_info_key("conn-B"): "worker-B",
        }
    )
    dispatcher = _wire(monkeypatch, [mine, sibling], client)

    sent = asyncio.run(
        dispatcher.dispatch_remote_event(
            "PRESENCE_UPDATE", {"user_id": "7001", "status": "online"}, [7001]
        )
    )

    assert sent == 1
    assert len(mine.sent) == 1
    assert len(sibling.sent) == 0


def test_unknown_owner_falls_back_to_local_delivery(monkeypatch):
    first = _Conn("conn-A", 7001)
    second = _Conn("conn-B", 7001)
    client = _Valkey({})
    dispatcher = _wire(monkeypatch, [first, second], client)

    sent = asyncio.run(dispatcher.dispatch_event(_event(), [7001]))

    assert sent == 2
    assert len(first.sent) == 1
    assert len(second.sent) == 1


def test_broker_error_falls_back_to_local_delivery(monkeypatch):
    first = _Conn("conn-A", 7001)
    second = _Conn("conn-B", 7001)
    client = _Valkey(boom=True)
    dispatcher = _wire(monkeypatch, [first, second], client)

    sent = asyncio.run(dispatcher.dispatch_event(_event(), [7001]))

    assert sent == 2
    assert len(first.sent) == 1
    assert len(second.sent) == 1
