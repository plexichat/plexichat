"""Scaling regression: detached reaction fan-out is bounded, shed and reaped.

Every reaction mutation (add, remove, moderator wipe) dispatches its WebSocket
event as a detached task so the HTTP response never waits on recipient
resolution or delivery. Reactions are among the hottest mutations in the API,
so a bare ``asyncio.create_task`` grew one task per request without limit
whenever the dispatcher was slower than the writers. These tests pin the shared
bounded registry on all three spawn sites: tasks are tracked, the cap sheds
excess work (closing the coroutine instead of leaving it un-awaited), the
registry drains back to zero once the dispatcher catches up, and a failing
fan-out has its outcome retrieved by the done callback instead of surfacing as
an unhandled task exception.

Run with: pytest src/tests/reactions/test_reaction_task_registry.py -q
"""

from __future__ import annotations

import asyncio
import inspect
import logging
from types import SimpleNamespace

import pytest

from src.api.routes import reactions as reactions_routes
from src.core.bounded_tasks import BoundedTaskRegistry

pytestmark = pytest.mark.unit

USER = 1
CHANNEL = 42
MESSAGE = 99


class _BlockingDispatch:
    """Stand-in for ``_dispatch_reaction_event`` that parks until released.

    Keeps the coroutine object the route built so a shed task can be checked
    for closure, and can fail once released to exercise outcome retrieval.
    """

    def __init__(self):
        self.started = 0
        self.release = asyncio.Event()
        self.coros = []
        self.fail = False

    def __call__(self, *args):
        coro = self._run(*args)
        self.coros.append(coro)
        return coro

    async def _run(self, *args):
        self.started += 1
        await self.release.wait()
        if self.fail:
            raise RuntimeError("dispatcher exploded")


class _Reactions:
    def add_reaction(self, user_id, message_id, emoji):
        return None

    def remove_reaction(self, user_id, message_id, emoji):
        return None

    def remove_all_reactions_for_emoji(self, user_id, message_id, emoji):
        return 3


async def _allow_rate_limit(**kwargs):
    return SimpleNamespace(allowed=True, retry_after=0)


def _request():
    return SimpleNamespace(state=SimpleNamespace(is_internal=False))


def _user():
    return SimpleNamespace(user_id=USER, token_type="user")


@pytest.fixture
def dispatch(monkeypatch):
    blocked = _BlockingDispatch()
    monkeypatch.setattr(reactions_routes.api, "get_reactions", lambda: _Reactions())
    # No server-channel alias and no timeout block on this path.
    monkeypatch.setattr(reactions_routes.api, "get_servers", lambda: None)
    monkeypatch.setattr(
        reactions_routes.ratelimit, "acheck_rate_limit", _allow_rate_limit
    )
    # The channel/view gates have their own suites; keep this test on the
    # registry path.
    monkeypatch.setattr(
        reactions_routes,
        "_validate_message_in_channel",
        lambda reactions, mid, cid: cid,
    )
    monkeypatch.setattr(reactions_routes, "_require_channel_view", lambda *a, **k: None)
    monkeypatch.setattr(
        reactions_routes, "_invalidate_reaction_read_cache", lambda: None
    )
    monkeypatch.setattr(reactions_routes, "log_admin_mutation", lambda *a, **k: None)
    monkeypatch.setattr(reactions_routes, "_dispatch_reaction_event", blocked)
    monkeypatch.setattr(
        reactions_routes,
        "_reaction_tasks",
        BoundedTaskRegistry("Reaction event", max_pending=4),
    )
    return blocked


async def _drain(registry: BoundedTaskRegistry) -> None:
    for _ in range(10):
        await asyncio.sleep(0)
    pending = [t for t in registry.pending_tasks() if not t.done()]
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
    for _ in range(5):
        await asyncio.sleep(0)


async def _add() -> None:
    await reactions_routes.add_reaction(
        str(CHANNEL), str(MESSAGE), "👍", _request(), _user()
    )


@pytest.mark.asyncio
async def test_add_reaction_fanout_is_registered_and_reaped(dispatch) -> None:
    registry = reactions_routes._reaction_tasks

    await _add()

    assert registry.pending == 1
    assert dispatch.started == 0, "the reaction response must not wait for fan-out"

    dispatch.release.set()
    await _drain(registry)

    assert dispatch.started == 1
    assert registry.pending == 0


@pytest.mark.asyncio
async def test_add_reaction_burst_is_shed_at_the_cap_instead_of_growing(
    dispatch,
) -> None:
    registry = reactions_routes._reaction_tasks

    for _ in range(registry.max_pending + 3):
        await _add()

    # Blocked fan-out tasks pile up only to the cap; the rest are shed.
    assert registry.pending == registry.max_pending
    assert registry.dropped == 3

    # Shed work is closed, not leaked as an un-awaited coroutine; retained
    # tasks stay live.
    states = [inspect.getcoroutinestate(coro) for coro in dispatch.coros]
    assert all(state == inspect.CORO_CLOSED for state in states[registry.max_pending :])
    assert all(state != inspect.CORO_CLOSED for state in states[: registry.max_pending])

    dispatch.release.set()
    await _drain(registry)

    assert registry.pending == 0
    assert dispatch.started == registry.max_pending


@pytest.mark.asyncio
async def test_failed_fanout_outcome_is_retrieved(dispatch, caplog) -> None:
    registry = reactions_routes._reaction_tasks
    dispatch.fail = True

    with caplog.at_level(logging.WARNING):
        await _add()
        dispatch.release.set()
        # Let the task finish and the done callback reap it; no gather here,
        # so the only consumer of the exception is the registry itself.
        for _ in range(10):
            await asyncio.sleep(0)

    assert registry.pending == 0
    assert any(
        "Reaction event task failed" in record.getMessage() for record in caplog.records
    ), "the done callback must retrieve and log the task outcome"


@pytest.mark.asyncio
async def test_remove_and_moderator_wipe_are_registered_too(dispatch) -> None:
    registry = reactions_routes._reaction_tasks

    await reactions_routes.remove_reaction(
        str(CHANNEL), str(MESSAGE), "👍", _request(), _user()
    )
    await reactions_routes.clear_reactions_for_emoji(
        str(CHANNEL), str(MESSAGE), "👍", _request(), _user()
    )

    assert registry.pending == 2
    assert dispatch.started == 0

    dispatch.release.set()
    await _drain(registry)

    assert dispatch.started == 2
    assert registry.pending == 0
