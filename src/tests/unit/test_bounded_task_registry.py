"""Unit tests for the shared bounded registry of detached asyncio tasks."""

import asyncio
import gc
import warnings

import pytest

from src.core.bounded_tasks import BoundedTaskRegistry


class _Blocker:
    def __init__(self):
        self.started = 0
        self.release = asyncio.Event()

    async def work(self):
        self.started += 1
        await self.release.wait()


async def _drain(registry: BoundedTaskRegistry) -> None:
    for _ in range(10):
        await asyncio.sleep(0)
    pending = [t for t in registry.pending_tasks() if not t.done()]
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
    for _ in range(5):
        await asyncio.sleep(0)


@pytest.mark.asyncio
async def test_spawn_tracks_and_reaps_completed_tasks() -> None:
    registry = BoundedTaskRegistry("unit", max_pending=2)

    assert registry.spawn(asyncio.sleep(0)) is True
    assert registry.pending == 1

    await _drain(registry)

    assert registry.pending == 0
    assert registry.dropped == 0


@pytest.mark.asyncio
async def test_burst_is_shed_at_the_cap_and_coroutines_are_closed() -> None:
    registry = BoundedTaskRegistry("unit", max_pending=2)
    blocker = _Blocker()

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        results = [registry.spawn(blocker.work()) for _ in range(5)]
        gc.collect()

    assert results == [True, True, False, False, False]
    assert registry.pending == 2
    assert registry.dropped == 3
    unawaited = [w for w in caught if "never awaited" in str(w.message)]
    assert unawaited == [], "a shed coroutine must be closed, not leaked"

    blocker.release.set()
    await _drain(registry)

    assert registry.pending == 0
    assert blocker.started == 2


@pytest.mark.asyncio
async def test_failed_task_exception_is_retrieved(caplog) -> None:
    registry = BoundedTaskRegistry("unit", max_pending=2)

    async def boom():
        raise RuntimeError("detached exploded")

    assert registry.spawn(boom()) is True
    await _drain(registry)

    assert registry.pending == 0
    assert "unit task failed: detached exploded" in caplog.text


@pytest.mark.asyncio
async def test_cancelled_task_is_reaped_without_logging(caplog) -> None:
    registry = BoundedTaskRegistry("unit", max_pending=2)
    blocker = _Blocker()
    assert registry.spawn(blocker.work()) is True
    await asyncio.sleep(0)

    task = registry.pending_tasks()[0]
    task.cancel()
    await _drain(registry)

    assert registry.pending == 0
    assert "task failed" not in caplog.text


def test_negative_cap_is_rejected() -> None:
    with pytest.raises(ValueError):
        BoundedTaskRegistry("unit", max_pending=-1)
