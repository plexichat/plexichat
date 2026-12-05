"""Cross-worker order stamps must not regress on a backwards wall clock.

``Event.timestamp`` is the stamp carried in a cross-worker envelope and used
by the receiving worker's per-resource watermark. A wall clock that steps
backwards (NTP correction, VM resume) used to give a logically newer local
event a smaller stamp, so the receiver dropped it as a stale delivery and the
node's view regressed. The publisher now clamps that stamp to a process-wide
high-water mark, keeping local publication order monotonic while staying on
the wall-clock scale shared by every worker in the cluster.

Two in-process nodes (producer + consumer) talk through a recording bus: no
real Valkey, no sleeps, scalar/attribute assertions only.
"""

import json
from unittest.mock import AsyncMock, MagicMock

import pytest

import src.api.websocket.__init__ as ws_mod
import src.core.database as database_module
import src.core.events.models as models
from src.core.events.dedupe import CrossWorkerDedupe
from src.core.events.manager import EventManager, clear_envelope_template_cache
from src.core.events.models import Event
from src.core.events.types import EventType

pytestmark = pytest.mark.unit

USER = 101
WORKBOOK = 77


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

    def publish(self, event):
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


@pytest.mark.asyncio
async def test_newer_event_survives_backwards_wall_clock(monkeypatch, bus):
    producer = _Node("worker-A", bus)
    receiver = _Node("worker-B", bus)

    # Drive the wall clock directly: no sleeping and no real clock changes.
    now = {"t": 2.0}
    monkeypatch.setattr(models.time, "time", lambda: now["t"])

    earlier = Event(
        EventType.WORKBOOK_UPDATE,
        {"workbook_id": str(WORKBOOK), "revision": 1},
    )
    now["t"] = 1.5  # wall clock steps backwards between the two publications
    later = Event(
        EventType.WORKBOOK_UPDATE,
        {"workbook_id": str(WORKBOOK), "revision": 2},
    )

    assert later.timestamp >= earlier.timestamp  # no stamp regression

    first = producer.publish(earlier)
    second = producer.publish(later)
    assert first["ts"] == earlier.timestamp
    assert second["ts"] == later.timestamp
    assert second["ts"] >= first["ts"]

    # Deliver in publication order. Without the monotonic guard the second
    # (logically newer) revision carries a smaller stamp and is dropped.
    await _deliver(monkeypatch, receiver, first)
    await _deliver(monkeypatch, receiver, second)

    dispatched = [
        call.args for call in receiver.dispatcher.dispatch_remote_event.await_args_list
    ]
    assert len(dispatched) == 2
    assert dispatched[0][1]["revision"] == 1
    assert dispatched[1][1]["revision"] == 2
    assert receiver.dedupe.metrics()["stale_drops"] == 0
