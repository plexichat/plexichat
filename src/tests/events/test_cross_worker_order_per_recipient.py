"""Cross-worker ordering must be per recipient, not per worker.

Every worker receives every cross-worker event on the shared bus, including
events aimed at users with no socket on that worker. The monotonic delivery
guard kept ONE watermark per resource for the whole worker, so a newer event
for recipient Y advanced it even though Y is not connected here -- and a later,
legitimately older delivery for a *different* recipient X was dropped as
"stale" although X had never seen the newer event. X's client silently missed
the update while clients on other workers saw it. The same false drop happens
when two workers' wall clocks disagree: the fast clock's event poisons the
resource watermark for the slow clock's recipients.

Watermarks are now tracked per ``(resource, recipient)``: an event can only be
ordered away for a principal that actually received something newer. The
registry stays hard-bounded, so eviction still only forgets history.

In-process only: a recording bus, no real Valkey, no sleeps, scalar/attribute
assertions.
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

USER_X = 101
USER_Y = 202
WORKBOOK = 77
ORDER_KEY = f"workbook_id:{WORKBOOK}"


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

    def publish(self, data, timestamp, recipients):
        event = Event(EventType.WORKBOOK_UPDATE, data, timestamp=timestamp)
        self.manager._publish_cross_worker(event, recipients)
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
async def test_newer_delivery_for_one_recipient_does_not_drop_another(monkeypatch, bus):
    producer = _Node("worker-A", bus)
    receiver = _Node("worker-B", bus)

    newer_for_y = producer.publish(
        {"workbook_id": str(WORKBOOK), "revision": 9}, 2000, [USER_Y]
    )
    older_for_x = producer.publish(
        {"workbook_id": str(WORKBOOK), "revision": 8}, 1000, [USER_X]
    )

    await _deliver(monkeypatch, receiver, newer_for_y)
    await _deliver(monkeypatch, receiver, older_for_x)  # delayed peer delivery

    dispatched = _dispatched(receiver)
    assert len(dispatched) == 2
    assert dispatched[0][2] == [USER_Y]
    assert dispatched[1][2] == [USER_X]
    assert receiver.dedupe.metrics()["stale_drops"] == 0


@pytest.mark.asyncio
async def test_partial_audience_only_filters_the_stale_recipient(monkeypatch, bus):
    producer = _Node("worker-A", bus)
    receiver = _Node("worker-B", bus)

    newer_for_x = producer.publish(
        {"workbook_id": str(WORKBOOK), "revision": 9}, 2000, [USER_X]
    )
    older_for_both = producer.publish(
        {"workbook_id": str(WORKBOOK), "revision": 8}, 1000, [USER_X, USER_Y]
    )

    await _deliver(monkeypatch, receiver, newer_for_x)
    await _deliver(monkeypatch, receiver, older_for_both)

    dispatched = _dispatched(receiver)
    assert len(dispatched) == 2
    # X already applied revision 9: revision 8 is stale FOR X only.
    assert dispatched[1][2] == [USER_Y]
    assert receiver.dedupe.metrics()["stale_drops"] == 1


@pytest.mark.asyncio
async def test_same_recipient_keeps_the_monotonic_guard(monkeypatch, bus):
    producer = _Node("worker-A", bus)
    receiver = _Node("worker-B", bus)

    newer = producer.publish(
        {"workbook_id": str(WORKBOOK), "revision": 9}, 2000, [USER_X]
    )
    older = producer.publish(
        {"workbook_id": str(WORKBOOK), "revision": 7}, 1000, [USER_X]
    )

    await _deliver(monkeypatch, receiver, newer)
    await _deliver(monkeypatch, receiver, older)

    dispatched = _dispatched(receiver)
    assert len(dispatched) == 1
    assert dispatched[0][1]["revision"] == 9
    assert receiver.dedupe.metrics()["stale_drops"] == 1


@pytest.mark.asyncio
async def test_watermark_still_reports_newest_for_resource(monkeypatch, bus):
    producer = _Node("worker-A", bus)
    receiver = _Node("worker-B", bus)

    await _deliver(
        monkeypatch,
        receiver,
        producer.publish({"workbook_id": str(WORKBOOK), "revision": 9}, 2000, [USER_X]),
    )
    await _deliver(
        monkeypatch,
        receiver,
        producer.publish({"workbook_id": str(WORKBOOK), "revision": 8}, 1500, [USER_Y]),
    )

    # Observability keeps its resource-wide meaning (the newest stamp seen).
    assert receiver.dedupe.watermark(ORDER_KEY) == 2000
    # The producer's own registry is independent of the consumer's.
    assert producer.dedupe.watermark(ORDER_KEY) is None


@pytest.mark.asyncio
async def test_unordered_legacy_delivery_keeps_every_recipient(monkeypatch, bus):
    producer = _Node("worker-A", bus)
    receiver = _Node("worker-B", bus)

    await _deliver(
        monkeypatch,
        receiver,
        producer.publish({"workbook_id": str(WORKBOOK), "revision": 9}, 2000, [USER_X]),
    )
    legacy = producer.publish(
        {"workbook_id": str(WORKBOOK), "revision": 8}, 1000, [USER_X]
    )
    legacy.pop("ts")  # mixed-version peer without an order stamp

    await _deliver(monkeypatch, receiver, legacy)
    assert len(_dispatched(receiver)) == 2
    assert receiver.dedupe.metrics()["stale_drops"] == 0
