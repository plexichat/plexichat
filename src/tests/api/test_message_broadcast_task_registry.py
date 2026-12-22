"""Scaling regression: detached message fan-out tasks are bounded and reaped.

Every message write scheduled its WebSocket fan-out with a bare
``asyncio.create_task``: no strong reference (a task could be garbage
collected mid-flight), no exception retrieval and no ceiling, so a burst of
writes arriving faster than the dispatcher grew the process without limit.
These tests pin the bounded registry: every fan-out entry point registers its
task, the cap sheds excess work, and done callbacks reap finished tasks and
retrieve their exception.
"""

import asyncio
import gc
import warnings
from types import SimpleNamespace

import pytest

import src.api.websocket as ws_module
from src.api.routes.messages.messages_crud import broadcast as broadcast_mod
from src.api.routes.messages.messages_crud.broadcast import BroadcastMixin

pytestmark = pytest.mark.unit


class _BlockingDispatcher:
    """Dispatcher that parks every fan-out until the test releases it."""

    def __init__(self):
        self.started = 0
        self.release = asyncio.Event()

    async def dispatch_event(self, event, user_ids):
        self.started += 1
        await self.release.wait()


@pytest.fixture(autouse=True)
def _isolated_registry(monkeypatch):
    """Fresh registry with a tiny cap so a burst is cheap to simulate."""
    monkeypatch.setattr(broadcast_mod, "MAX_PENDING_BROADCAST_TASKS", 4)
    monkeypatch.setattr(broadcast_mod, "_pending_broadcast_tasks", set())
    monkeypatch.setattr(broadcast_mod, "_dropped_broadcast_tasks", 0)


@pytest.fixture
def ws(monkeypatch):
    dispatcher = _BlockingDispatcher()
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: dispatcher)
    # Audience resolution is covered elsewhere; this file is about task
    # bookkeeping, so skip the DB-backed recipient walk.
    monkeypatch.setattr(
        broadcast_mod, "_resolve_recipients", lambda *args, **kwargs: ([2], None)
    )
    return dispatcher


async def _drain() -> None:
    """Let scheduled fan-out tasks finish and their done callbacks run."""
    for _ in range(10):
        await asyncio.sleep(0)
    pending = [t for t in broadcast_mod._pending_broadcast_tasks if not t.done()]
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
    # Done callbacks are scheduled with call_soon once the task completes.
    for _ in range(5):
        await asyncio.sleep(0)


def _response():
    return SimpleNamespace(
        model_dump=lambda: {"id": "1", "content": "x", "deleted": False}
    )


def _actor():
    return SimpleNamespace(user_id=2, username="u")


def _fanout_calls():
    """One callable per fan-out entry point, all with the same bookkeeping."""
    return {
        "create": lambda m: m._broadcast_message_create(
            _response(), None, 10, object(), None, _actor()
        ),
        "update": lambda m: m._broadcast_message_update(
            _response(), 10, object(), None, _actor()
        ),
        "delete": lambda m: m._broadcast_message_delete(
            5001, 10, 10, object(), None, _actor()
        ),
        "delete_pair": lambda m: m._broadcast_message_delete_pair(
            _response(), 5001, 10, 10, object(), None, _actor()
        ),
    }


@pytest.mark.parametrize(
    ("entry", "dispatches"),
    [
        ("create", 1),
        ("update", 1),
        ("delete", 1),
        # The pair entry fans the tombstone UPDATE and the DELETE out together.
        ("delete_pair", 2),
    ],
)
@pytest.mark.asyncio
async def test_every_fanout_entry_registers_and_reaps_its_task(ws, entry, dispatches):
    await _fanout_calls()[entry](BroadcastMixin())

    assert broadcast_mod.pending_broadcast_tasks() == 1
    assert ws.started == 0, "the request must not wait for the fan-out"

    ws.release.set()
    await _drain()

    assert ws.started == dispatches
    assert broadcast_mod.pending_broadcast_tasks() == 0


@pytest.mark.asyncio
async def test_burst_is_shed_at_the_cap_instead_of_growing(ws):
    mixin = BroadcastMixin()
    burst = broadcast_mod.MAX_PENDING_BROADCAST_TASKS + 3
    for _ in range(burst):
        await mixin._broadcast_message_create(
            _response(), None, 10, object(), None, _actor()
        )

    # Blocked fan-out tasks pile up only to the cap; the rest are shed.
    assert broadcast_mod.pending_broadcast_tasks() == (
        broadcast_mod.MAX_PENDING_BROADCAST_TASKS
    )
    assert broadcast_mod.dropped_broadcast_tasks() == 3

    ws.release.set()
    await _drain()

    assert broadcast_mod.pending_broadcast_tasks() == 0
    assert ws.started == broadcast_mod.MAX_PENDING_BROADCAST_TASKS


@pytest.mark.asyncio
async def test_failed_task_exception_is_retrieved(caplog):
    async def boom():
        raise RuntimeError("fan-out exploded")

    assert broadcast_mod._spawn_broadcast(boom()) is True
    assert broadcast_mod.pending_broadcast_tasks() == 1

    await _drain()

    assert broadcast_mod.pending_broadcast_tasks() == 0
    # The done callback called task.exception(): without it asyncio would
    # only report "Task exception was never retrieved" at collection time.
    assert "Message broadcast task failed: fan-out exploded" in caplog.text


@pytest.mark.asyncio
async def test_shed_coroutine_is_closed_not_left_unawaited(monkeypatch):
    monkeypatch.setattr(broadcast_mod, "_pending_broadcast_tasks", set())
    monkeypatch.setattr(broadcast_mod, "MAX_PENDING_BROADCAST_TASKS", 0)

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        assert broadcast_mod._spawn_broadcast(asyncio.sleep(0)) is False
        gc.collect()

    unawaited = [w for w in caught if "never awaited" in str(w.message)]
    assert unawaited == [], "a shed coroutine must be closed, not leaked"
