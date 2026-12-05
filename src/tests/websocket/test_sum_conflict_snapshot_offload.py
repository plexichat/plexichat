"""SUM_OP conflict recovery must not block the gateway event loop.

The normal apply path offloads ``manager.apply_operation`` via
``asyncio.to_thread``. The conflict reply rebuilt a DB-backed snapshot with
synchronous ``get_workbook`` / ``replay_operations`` calls directly in the
event loop, stalling every other connection while one stale op rebased. These
tests pin that both blocking reads are dispatched through ``to_thread``, run
off the loop thread, and leave the loop free to run other coroutines while the
snapshot is being built. Assertions are call counts, arguments, thread
identity and flags -- no timing.
"""

import asyncio
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest

from src.api.websocket.handlers import sum as sum_handler
from src.api.websocket.handlers.sum import SumHandler
from src.core.suite.sum.manager import SumConflictError

WORKBOOK_ID = 9007199254740993


def _connection() -> SimpleNamespace:
    return SimpleNamespace(
        is_authenticated=True, user_id=1, connection_id="conn-conflict-offload"
    )


def _op() -> dict:
    return {
        "operation_id": "op-conflict-offload",
        "operation_type": "set_cell",
        "sheet_id": 1,
        "base_revision": 99,
        "cells": [{"row": 0, "column": 0, "value_type": "text", "value": "x"}],
    }


@pytest.mark.asyncio
async def test_conflict_snapshot_is_offloaded_and_loop_yields(monkeypatch) -> None:
    loop = asyncio.get_running_loop()
    loop_thread = threading.get_ident()

    probe_started = asyncio.Event()
    probe_released = threading.Event()
    offloaded = []
    worker_threads = []

    real_to_thread = asyncio.to_thread

    def _spy_to_thread(func, /, *args, **kwargs):
        offloaded.append(id(func))
        return real_to_thread(func, *args, **kwargs)

    def _get_workbook(user_id, workbook_id):
        worker_threads.append(threading.get_ident())
        # Ask the loop to advance the probe coroutine, then wait until it has.
        # If this helper ran ON the loop, the probe could never run and the
        # wait would fail -- that is the loop-yield assertion. The timeout is
        # only a deadlock guard; the assertion is on a boolean flag.
        loop.call_soon_threadsafe(probe_started.set)
        assert probe_released.wait(5)
        return {"current_revision": 4}

    def _replay(user_id, workbook_id, after_revision=0):
        worker_threads.append(threading.get_ident())
        return []

    manager = Mock()
    apply_op = manager.apply_operation
    get_wb = manager.get_workbook
    replay = manager.replay_operations
    apply_op.side_effect = SumConflictError("stale")
    get_wb.side_effect = _get_workbook
    replay.side_effect = _replay

    registry = Mock()
    registry.subscribe.return_value = True
    sender = AsyncMock(return_value=True)

    monkeypatch.setattr(sum_handler, "_get_sum_manager", lambda: manager)
    monkeypatch.setattr(sum_handler, "get_sum_subscription_registry", lambda: registry)
    monkeypatch.setattr(sum_handler, "send_sum_sync", sender)
    monkeypatch.setattr(sum_handler.asyncio, "to_thread", _spy_to_thread)

    handler = SumHandler()
    monkeypatch.setattr(handler, "reauthorize_subscriptions", lambda _c: [])
    dispatcher = Mock()
    dispatcher._rate_limit_per_minute = 120

    loop_ran = []

    async def _probe():
        await probe_started.wait()
        probe_released.set()
        loop_ran.append(True)

    probe_task = asyncio.create_task(_probe())

    result = await handler.handle_sum_op(
        _connection(), {"workbook_id": WORKBOOK_ID, "op": _op()}, dispatcher
    )

    assert result == (None, None, None)
    assert loop_ran == [True]
    assert probe_task.done()
    # apply_operation was already offloaded by the sibling path; the conflict
    # snapshot's two DB reads must now be offloaded too, in order.
    assert offloaded == [id(apply_op), id(get_wb), id(replay)]
    assert worker_threads and all(t != loop_thread for t in worker_threads)
    get_wb.assert_called_once_with(1, WORKBOOK_ID)
    replay.assert_called_once_with(1, WORKBOOK_ID, after_revision=99)
    sender.assert_awaited_once()
    assert sender.await_args.args[1] == WORKBOOK_ID
    assert sender.await_args.args[2] == 4
    assert sender.await_args.args[3] == []
