"""Scaling regression: detached pin/unpin fan-out is bounded, shed and reaped.

Pin and unpin dispatch their MESSAGE_UPDATE WebSocket event as a detached task
so the HTTP response never waits on recipient resolution or delivery. Without a
cap, a burst of pin/unpin requests against a slow dispatcher grows one task per
request without limit. These tests pin the shared bounded registry on both
spawn sites: tasks are tracked, the cap sheds excess work (closing the
coroutine instead of leaving it un-awaited), the registry drains back to zero
once the dispatcher catches up, and a failing task's outcome is retrieved by
the done callback instead of surfacing as an unhandled task exception.

Run with: pytest src/tests/api/test_pin_task_registry.py -q
"""

from __future__ import annotations

import asyncio
import inspect
import logging
from types import SimpleNamespace

import pytest

import src.api.websocket as ws_module
from src.api.routes.messages import pins as pins_routes
from src.core.bounded_tasks import BoundedTaskRegistry

pytestmark = pytest.mark.unit

USER = 1
CHANNEL = 42
MESSAGE = 99


class _BlockingDispatcher:
    """Stand-in dispatcher that parks each fan-out until released.

    Counts started dispatches so a test can prove the response returned before
    the fan-out ran, and can fail once released to exercise outcome retrieval.
    """

    def __init__(self):
        self.started = 0
        self.release = asyncio.Event()
        self.fail = False

    async def dispatch_event(self, event, user_ids):
        self.started += 1
        await self.release.wait()
        if self.fail:
            raise RuntimeError("dispatcher exploded")


class _Messaging:
    """Minimal messaging backend; the route's gates are stubbed in the test."""

    def get_message(self, user_id, message_id):
        return SimpleNamespace(id=message_id, conversation_id=7)

    def pin_message(self, user_id, message_id):
        return None

    def unpin_message(self, user_id, message_id):
        return None


class _RecordingRegistry(BoundedTaskRegistry):
    """Real registry that also remembers each coroutine and its verdict.

    Lets a burst test inspect the coroutines the route handed over: the ones
    shed at the cap must be closed, the retained ones must still be live.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.spawned = []

    def spawn(self, coro):
        scheduled = super().spawn(coro)
        self.spawned.append((coro, scheduled))
        return scheduled


def _user():
    return SimpleNamespace(user_id=USER, token_type="user")


@pytest.fixture
def env(monkeypatch):
    dispatcher = _BlockingDispatcher()
    registry = _RecordingRegistry("Pin update", max_pending=4)

    monkeypatch.setattr(pins_routes.api, "get_messaging", lambda: _Messaging())
    # No server-channel alias on this path; the channel/view gates have their
    # own suites, so keep this test on the registry wiring.
    monkeypatch.setattr(pins_routes.api, "get_servers", lambda: None)
    monkeypatch.setattr(pins_routes, "_message_to_response", lambda *a, **k: {})
    monkeypatch.setattr(pins_routes, "_fanout_safe_message_body", lambda body: body)
    monkeypatch.setattr(pins_routes, "_resolve_recipients", lambda *a, **k: ([2], None))
    monkeypatch.setattr(pins_routes, "_require_channel_view", lambda *a, **k: None)
    monkeypatch.setattr(
        pins_routes, "_require_message_channel_view", lambda *a, **k: None
    )
    monkeypatch.setattr(
        pins_routes._channel_guard,
        "_resolve_channel_scope",
        lambda *a, **k: SimpleNamespace(channel_id=CHANNEL),
    )
    monkeypatch.setattr(
        pins_routes._channel_guard, "_ensure_message_in_channel", lambda *a, **k: None
    )
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: dispatcher)

    import src.core.events as events_module
    import src.core.events.gateway_emit as gateway_emit

    monkeypatch.setattr(
        events_module,
        "build_message_update",
        lambda body, **kwargs: SimpleNamespace(event_type="MESSAGE_UPDATE", **kwargs),
    )
    monkeypatch.setattr(gateway_emit, "emit_channel_pins_update", lambda **kwargs: None)
    monkeypatch.setattr(pins_routes, "_pin_tasks", registry)

    return SimpleNamespace(dispatcher=dispatcher, registry=registry)


async def _drain(registry):
    for _ in range(10):
        await asyncio.sleep(0)
    pending = [t for t in registry.pending_tasks() if not t.done()]
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
    for _ in range(5):
        await asyncio.sleep(0)


async def _pin():
    return await pins_routes.pin_message(
        str(CHANNEL), str(MESSAGE), current_user=_user()
    )


async def _unpin():
    return await pins_routes.unpin_message(
        str(CHANNEL), str(MESSAGE), current_user=_user()
    )


@pytest.mark.asyncio
async def test_pin_fanout_is_registered_and_reaped(env):
    registry, dispatcher = env.registry, env.dispatcher

    await _pin()

    assert registry.pending == 1
    assert dispatcher.started == 0, "the pin response must not wait for fan-out"

    dispatcher.release.set()
    await _drain(registry)

    assert dispatcher.started == 1
    assert registry.pending == 0


@pytest.mark.asyncio
async def test_pin_burst_is_shed_at_the_cap_instead_of_growing(env):
    registry, dispatcher = env.registry, env.dispatcher

    for _ in range(registry.max_pending + 3):
        await _pin()

    # Blocked fan-out tasks pile up only to the cap; the rest are shed.
    assert registry.pending == registry.max_pending
    assert registry.dropped == 3

    # Shed work is closed, not leaked as an un-awaited coroutine; retained
    # tasks stay live.
    shed = [coro for coro, scheduled in registry.spawned if not scheduled]
    kept = [coro for coro, scheduled in registry.spawned if scheduled]
    assert len(shed) == 3
    assert all(inspect.getcoroutinestate(c) == inspect.CORO_CLOSED for c in shed)
    assert all(inspect.getcoroutinestate(c) != inspect.CORO_CLOSED for c in kept)

    dispatcher.release.set()
    await _drain(registry)

    assert registry.pending == 0
    assert dispatcher.started == registry.max_pending


@pytest.mark.asyncio
async def test_failed_pin_task_outcome_is_retrieved(env, caplog):
    registry = env.registry

    async def _boom():
        raise RuntimeError("fan-out exploded")

    with caplog.at_level(logging.WARNING):
        assert registry.spawn(_boom()) is True
        for _ in range(10):
            await asyncio.sleep(0)

    assert registry.pending == 0
    assert any(
        "Pin update task failed" in record.getMessage() for record in caplog.records
    ), "the done callback must retrieve and log the task outcome"


@pytest.mark.asyncio
async def test_unpin_fanout_is_registered_too(env):
    registry, dispatcher = env.registry, env.dispatcher

    await _pin()
    await _unpin()

    assert registry.pending == 2
    assert dispatcher.started == 0

    dispatcher.release.set()
    await _drain(registry)

    assert dispatcher.started == 2
    assert registry.pending == 0
