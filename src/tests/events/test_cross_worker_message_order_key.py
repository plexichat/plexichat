"""Cross-worker ordering must be per-object, not per-channel.

The monotonic delivery guard keys deliveries by the first id field present in
the payload. Message-family payloads carry the MESSAGE id as ``id`` and the
containing channel as ``channel_id``; with ``channel_id`` ranked first, every
message in a channel shared ONE watermark. A delayed/out-of-order
MESSAGE_CREATE for message B was then dropped as "stale" after a newer event
for message A, so clients on that worker silently missed B while clients on
the publishing worker saw it.

The key now prefers the event's own object id over broad scope ids. All
assertions are scalar/attribute based; no real Valkey and no sleeps.
"""

import json
from unittest.mock import AsyncMock, MagicMock

import pytest

import src.api.websocket.__init__ as ws_mod
import src.core.database as database_module
from src.core.events.dedupe import CrossWorkerDedupe
from src.core.events.manager import EventManager, clear_envelope_template_cache
from src.core.events.models import Event
from src.core.events.types import EventType

pytestmark = pytest.mark.unit

USER = 101
CHANNEL = 555
MESSAGE_A = 9001
MESSAGE_B = 9002


class _RecordingBus:
    """Stand-in for Valkey pub/sub; no server and no timing."""

    def __init__(self):
        self.published = []

    def publish(self, channel, message):
        self.published.append(message)
        return 1


class _Node:
    """One in-process worker: own publisher, registry and gateway listener."""

    def __init__(self, worker_id, bus):
        self.worker_id = worker_id
        self.bus = bus
        self.dedupe = CrossWorkerDedupe()
        self.manager = EventManager()
        self.manager.set_worker_id(worker_id)
        self.manager.set_cross_worker_dedupe(self.dedupe)
        self.dispatcher = MagicMock()
        self.dispatcher.dispatch_remote_event = AsyncMock(return_value=1)

    def publish(self, event_type, data, timestamp):
        event = Event(event_type=event_type, data=data, timestamp=timestamp)
        self.manager._publish_cross_worker(event, [USER])
        assert self.bus.published
        return json.loads(self.bus.published[-1])


@pytest.fixture(autouse=True)
def bus(monkeypatch):
    clear_envelope_template_cache()
    recording = _RecordingBus()
    monkeypatch.setattr(database_module, "valkey_available", lambda: True)
    monkeypatch.setattr(database_module, "get_valkey_client", lambda: recording)
    yield recording
    clear_envelope_template_cache()


async def _deliver(monkeypatch, node, envelope):
    """Feed one wire envelope into this node's listener only."""
    monkeypatch.setattr(ws_mod, "_cross_worker_dedupe", node.dedupe)
    monkeypatch.setattr(ws_mod, "_dispatcher", node.dispatcher)
    monkeypatch.setattr(ws_mod, "_get_worker_id", lambda: node.worker_id)
    await ws_mod._handle_cross_worker_message(json.dumps(envelope))


def _dispatched(node):
    return [
        call.args[0]
        for call in node.dispatcher.dispatch_remote_event.await_args_list
    ]


def test_distinct_messages_in_one_channel_do_not_share_an_order_key():
    first = ws_mod._cross_worker_order_key(
        "MESSAGE_CREATE", {"id": str(MESSAGE_A), "channel_id": str(CHANNEL)}
    )
    second = ws_mod._cross_worker_order_key(
        "MESSAGE_UPDATE", {"id": str(MESSAGE_B), "channel_id": str(CHANNEL)}
    )
    assert first == f"id:{MESSAGE_A}"
    assert second == f"id:{MESSAGE_B}"
    assert first != second


@pytest.mark.asyncio
async def test_delayed_message_for_another_message_is_not_dropped(monkeypatch, bus):
    producer = _Node("worker-A", bus)
    receiver = _Node("worker-B", bus)

    newer = producer.publish(
        EventType.MESSAGE_CREATE,
        {"id": str(MESSAGE_A), "channel_id": str(CHANNEL), "content": "A"},
        2000,
    )
    delayed = producer.publish(
        EventType.MESSAGE_CREATE,
        {"id": str(MESSAGE_B), "channel_id": str(CHANNEL), "content": "B"},
        1000,
    )
    assert newer["id"] != delayed["id"]

    await _deliver(monkeypatch, receiver, newer)
    await _deliver(monkeypatch, receiver, delayed)  # out-of-order peer delivery

    assert _dispatched(receiver) == [
        EventType.MESSAGE_CREATE.value,
        EventType.MESSAGE_CREATE.value,
    ]
    assert receiver.dedupe.metrics()["stale_drops"] == 0


@pytest.mark.asyncio
async def test_delayed_update_for_same_message_is_still_dropped(monkeypatch, bus):
    producer = _Node("worker-A", bus)
    receiver = _Node("worker-B", bus)

    newer = producer.publish(
        EventType.MESSAGE_UPDATE,
        {"id": str(MESSAGE_A), "channel_id": str(CHANNEL), "content": "new"},
        2000,
    )
    older = producer.publish(
        EventType.MESSAGE_UPDATE,
        {"id": str(MESSAGE_A), "channel_id": str(CHANNEL), "content": "old"},
        1000,
    )

    await _deliver(monkeypatch, receiver, newer)
    await _deliver(monkeypatch, receiver, older)

    assert _dispatched(receiver) == [EventType.MESSAGE_UPDATE.value]
    assert receiver.dedupe.metrics()["stale_drops"] == 1
