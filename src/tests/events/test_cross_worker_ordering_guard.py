"""Cross-worker deliveries must be monotonic per receiving worker.

A Valkey re-delivery (reconnect, retry, slow peer) used to hand a sibling
worker an older artifact/workbook revision after a newer one, or the delete
half of a delete/re-add sequence after the re-add. The envelope carried no
ordering stamp, so the receiver fanned both out and the node's view regressed.

The publisher now stamps ``Event.timestamp`` in the envelope and each worker's
dedupe/order registry keeps a bounded per-resource watermark. These tests wire
TWO in-process service instances (producer + consumer, each with its own
registry) to a recording bus: no real Valkey, no sleeps, scalar/attribute
assertions only. Security revocations stay exempt so authorization still fails
closed even when their stamp is older.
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
WORKBOOK = 77
ARTIFACT = 88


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
    return [call.args for call in node.dispatcher.dispatch_remote_event.await_args_list]


@pytest.mark.asyncio
async def test_delayed_older_workbook_revision_is_dropped(monkeypatch, bus):
    producer = _Node("worker-A", bus)
    receiver = _Node("worker-B", bus)

    newer = producer.publish(
        EventType.WORKBOOK_UPDATE,
        {"workbook_id": str(WORKBOOK), "revision": 9},
        2000,
    )
    older = producer.publish(
        EventType.WORKBOOK_UPDATE,
        {"workbook_id": str(WORKBOOK), "revision": 7},
        1000,
    )
    # Distinct publications of the same shape must not inherit a cached stamp.
    assert newer["ts"] == 2000
    assert older["ts"] == 1000
    assert newer["id"] != older["id"]

    await _deliver(monkeypatch, receiver, newer)
    await _deliver(monkeypatch, receiver, older)  # delayed peer delivery

    dispatched = _dispatched(receiver)
    assert len(dispatched) == 1
    assert dispatched[0][0] == EventType.WORKBOOK_UPDATE.value
    assert dispatched[0][1]["revision"] == 9
    assert receiver.dedupe.watermark(f"workbook_id:{WORKBOOK}") == 2000
    assert receiver.dedupe.metrics()["stale_drops"] == 1
    # The producer's own registry is independent of the consumer's.
    assert producer.dedupe.watermark(f"workbook_id:{WORKBOOK}") is None


@pytest.mark.asyncio
async def test_delayed_delete_after_readd_is_dropped(monkeypatch, bus):
    producer = _Node("worker-A", bus)
    receiver = _Node("worker-B", bus)

    stale_delete = producer.publish(
        EventType.ARTIFACT_DELETE, {"artifact_id": str(ARTIFACT)}, 1000
    )
    readd = producer.publish(
        EventType.ARTIFACT_CREATE,
        {"artifact_id": str(ARTIFACT), "rev": 4},
        2000,
    )

    await _deliver(monkeypatch, receiver, readd)
    await _deliver(monkeypatch, receiver, stale_delete)

    dispatched = _dispatched(receiver)
    assert len(dispatched) == 1
    assert dispatched[0][0] == EventType.ARTIFACT_CREATE.value
    assert dispatched[0][1]["rev"] == 4
    assert receiver.dedupe.metrics()["stale_drops"] == 1


@pytest.mark.asyncio
async def test_ordering_state_is_per_in_process_worker(monkeypatch, bus):
    producer = _Node("worker-A", bus)
    node_a = _Node("worker-B", bus)
    node_b = _Node("worker-C", bus)

    older = producer.publish(
        EventType.WORKBOOK_UPDATE,
        {"workbook_id": str(WORKBOOK), "revision": 3},
        1000,
    )
    newer = producer.publish(
        EventType.WORKBOOK_UPDATE,
        {"workbook_id": str(WORKBOOK), "revision": 8},
        2000,
    )

    # Node B observes the natural order; both updates are legitimate there.
    await _deliver(monkeypatch, node_a, older)
    await _deliver(monkeypatch, node_a, newer)
    assert len(_dispatched(node_a)) == 2
    assert node_a.dedupe.metrics()["stale_drops"] == 0

    # Node C saw the newer revision first: the delayed older one is dropped
    # only on C, proving the watermark is per service instance.
    await _deliver(monkeypatch, node_b, newer)
    await _deliver(monkeypatch, node_b, older)
    assert len(_dispatched(node_b)) == 1
    assert node_b.dedupe.metrics()["stale_drops"] == 1


@pytest.mark.asyncio
async def test_security_revocation_never_ordered_away(monkeypatch, bus):
    producer = _Node("worker-A", bus)
    receiver = _Node("worker-B", bus)

    newer = producer.publish(
        EventType.WORKBOOK_UPDATE,
        {"workbook_id": str(WORKBOOK), "revision": 9},
        5000,
    )
    revocation = producer.publish(
        EventType.SECURITY_LOGOUT, {"user_id": str(USER)}, 1000
    )

    await _deliver(monkeypatch, receiver, newer)
    await _deliver(monkeypatch, receiver, revocation)

    dispatched = _dispatched(receiver)
    assert len(dispatched) == 2
    assert dispatched[1][0] == EventType.SECURITY_LOGOUT.value
    assert dispatched[1][1]["user_id"] == str(USER)
    assert receiver.dedupe.metrics()["stale_drops"] == 0
