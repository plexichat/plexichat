"""Regression: cross-worker dedupe state is scoped per service instance.

Two workers in one process must behave like two separate processes: a worker
that publishes records the envelope id in ITS OWN registry so it can drop its
echo, but that record must not suppress the same event in a peer worker's
listener.  One process-wide singleton conflated the two and silently lost
peer delivery.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock

import pytest

import src.api.websocket.__init__ as ws_mod
import src.core.database as database_module
from src.core.events.dedupe import CrossWorkerDedupe
from src.core.events.manager import EventManager
from src.core.events.models import Event
from src.core.events.types import EventType

pytestmark = pytest.mark.unit


class _RecordingBus:
    """Stand-in for Valkey: records wire payloads, needs no server."""

    def __init__(self):
        self.published = []

    def publish(self, channel, message):
        self.published.append(message)
        return 1


def _event():
    return Event(event_type=EventType.PRESENCE_UPDATE, data={"k": "v"})


def _wire_bus(monkeypatch, bus):
    monkeypatch.setattr(database_module, "valkey_available", lambda: True)
    monkeypatch.setattr(database_module, "get_valkey_client", lambda: bus)


def _wire_listener(monkeypatch, worker_id, dedupe):
    dispatcher = MagicMock()
    dispatcher.dispatch_remote_event = AsyncMock(return_value=1)
    monkeypatch.setattr(ws_mod, "_dispatcher", dispatcher)
    monkeypatch.setattr(ws_mod, "_get_worker_id", lambda: worker_id)
    monkeypatch.setattr(ws_mod, "_cross_worker_dedupe", dedupe)
    return dispatcher


@pytest.mark.asyncio
async def test_peer_instance_receives_event_published_by_sibling(monkeypatch):
    """The publisher's echo record must not suppress delivery to a peer."""
    dedupe_a = CrossWorkerDedupe()
    dedupe_b = CrossWorkerDedupe()
    em_a = EventManager()
    em_a.set_worker_id("worker-A")
    em_a.set_cross_worker_dedupe(dedupe_a)
    em_b = EventManager()
    em_b.set_worker_id("worker-B")
    em_b.set_cross_worker_dedupe(dedupe_b)

    bus = _RecordingBus()
    _wire_bus(monkeypatch, bus)
    dispatcher_b = _wire_listener(monkeypatch, "worker-B", dedupe_b)

    em_a._publish_cross_worker(_event(), [101])

    assert len(bus.published) == 1
    body = json.loads(bus.published[0])
    assert body["sw"] == "worker-A"
    event_id = body["id"]
    assert isinstance(event_id, str) and event_id.startswith("worker-A:")
    # Only the publisher's registry knows the id; the peer's is untouched.
    assert dedupe_a.metrics()["size"] == 1
    assert dedupe_b.metrics()["size"] == 0

    await ws_mod._handle_cross_worker_message(bus.published[0])

    dispatcher_b.dispatch_remote_event.assert_awaited_once_with(
        EventType.PRESENCE_UPDATE.value, {"k": "v"}, [101], scope=[None, None]
    )
    assert dedupe_b.metrics()["size"] == 1


@pytest.mark.asyncio
async def test_publisher_does_not_consume_its_own_echo(monkeypatch):
    """A worker must not dispatch the envelope it just published."""
    dedupe_a = CrossWorkerDedupe()
    em_a = EventManager()
    em_a.set_worker_id("worker-A")
    em_a.set_cross_worker_dedupe(dedupe_a)

    bus = _RecordingBus()
    _wire_bus(monkeypatch, bus)
    dispatcher_a = _wire_listener(monkeypatch, "worker-A", dedupe_a)

    em_a._publish_cross_worker(_event(), [101])
    assert len(bus.published) == 1
    body = json.loads(bus.published[0])
    assert body["sw"] == "worker-A"
    assert body["id"].startswith("worker-A:")

    await ws_mod._handle_cross_worker_message(bus.published[0])

    # No second local delivery from the echo: local fan-out is the caller's.
    assert dispatcher_a.dispatch_remote_event.await_count == 0
