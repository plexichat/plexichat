"""Scaling regression: detached typing fan-out is bounded and reaped.

Every typing POST schedules its WebSocket fan-out with a detached task so the
request never waits on recipient delivery. Typing is the highest-frequency
fan-out in the API (one event every few seconds per composer), so a bare
``asyncio.create_task`` grew one task per event without limit when the
dispatcher was slower than the typers. These tests pin the shared bounded
registry on that path: tasks are tracked, the cap sheds excess work (closing
the coroutine), and the registry drains back to zero when the dispatcher
catches up.

Run with: pytest src/tests/api/test_typing_task_registry.py -q
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

import src.api as api_module
import src.api.websocket as ws_module
from src.api.routes.messages import typing as typing_mod
from src.api.routes.messages.typing import trigger_typing
from src.api.websocket.handlers import presence as hp
from src.core.auth.models import AccountType, TokenInfo
from src.core.bounded_tasks import BoundedTaskRegistry

pytestmark = pytest.mark.api


def _token(uid: int) -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username=f"user{uid}",
        account_type=AccountType.USER,
    )


class _Presence:
    def start_typing(self, user_id, channel_id):
        pass


class _BlockingDispatcher:
    """Dispatcher that parks every typing fan-out until the test releases it."""

    def __init__(self):
        self.started = 0
        self.release = asyncio.Event()

    async def dispatch_event(self, event, user_ids):
        self.started += 1
        await self.release.wait()


def _wire(monkeypatch, cap: int) -> _BlockingDispatcher:
    dispatcher = _BlockingDispatcher()
    channel = SimpleNamespace(id=500, server_id=100, channel_type=None)

    monkeypatch.setattr(api_module, "get_presence", lambda: _Presence())
    monkeypatch.setattr(
        api_module,
        "get_servers",
        lambda: SimpleNamespace(
            get_channel=lambda cid, uid: channel,
            channel_exists=lambda cid: True,
        ),
    )
    monkeypatch.setattr(api_module, "get_messaging", lambda: None)
    monkeypatch.setattr(hp, "_get_channel_recipients", lambda uid, cid: ([2, 3], 100))

    import src.core.database as database_module
    import src.core.relationships as rel_module

    # Force the single-node direct-dispatch path deterministically.
    monkeypatch.setattr(database_module, "valkey_available", lambda: False)
    monkeypatch.setattr(rel_module, "_setup_complete", True, raising=False)
    monkeypatch.setattr(rel_module, "_manager", object(), raising=False)
    monkeypatch.setattr(rel_module, "get_all_blocked_ids", lambda uid: [])

    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: dispatcher)
    monkeypatch.setattr(
        typing_mod,
        "_typing_tasks",
        BoundedTaskRegistry("Typing indicator", max_pending=cap),
    )
    return dispatcher


async def _drain(registry: BoundedTaskRegistry) -> None:
    for _ in range(10):
        await asyncio.sleep(0)
    pending = [t for t in registry.pending_tasks() if not t.done()]
    if pending:
        await asyncio.gather(*pending, return_exceptions=True)
    for _ in range(5):
        await asyncio.sleep(0)


@pytest.mark.asyncio
async def test_typing_fanout_is_registered_and_reaped(monkeypatch) -> None:
    dispatcher = _wire(monkeypatch, cap=4)
    registry = typing_mod._typing_tasks

    await trigger_typing("500", _token(1))

    assert registry.pending == 1
    assert dispatcher.started == 0, "the request must not wait for the fan-out"

    dispatcher.release.set()
    await _drain(registry)

    assert dispatcher.started == 1
    assert registry.pending == 0


@pytest.mark.asyncio
async def test_typing_burst_is_shed_at_the_cap_instead_of_growing(monkeypatch) -> None:
    dispatcher = _wire(monkeypatch, cap=4)
    registry = typing_mod._typing_tasks

    for _ in range(registry.max_pending + 3):
        await trigger_typing("500", _token(1))

    # Blocked fan-out tasks pile up only to the cap; the rest are shed.
    assert registry.pending == registry.max_pending
    assert registry.dropped == 3

    dispatcher.release.set()
    await _drain(registry)

    assert registry.pending == 0
    assert dispatcher.started == registry.max_pending
