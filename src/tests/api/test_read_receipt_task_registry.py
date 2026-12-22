"""Scaling regression: detached read-receipt fan-out is bounded and reaped.

Every ACK schedules its MESSAGE_ACK broadcast as a detached task so the read
mutation never waits on recipient resolution or delivery, and the bulk route
fans out one event per marked channel. Read receipts are the highest-frequency
fan-out after typing -- every message a user reads emits one -- so a bare
``asyncio.create_task`` grew one task per ack without limit whenever the
dispatcher was slower than the readers. These tests pin the shared bounded
registry on both ack paths: tasks are tracked, the cap sheds excess work
(closing the coroutine), and the registry drains back to zero once the
dispatcher catches up.

Run with: pytest src/tests/api/test_read_receipt_task_registry.py -q
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

import src.api as api_module
import src.api.websocket as ws_module
import src.core.messaging as core_messaging
from src.api.routes.messages import read_receipts as rr
from src.core.bounded_tasks import BoundedTaskRegistry

pytestmark = pytest.mark.api

USER = 1
OTHER = 2
CID = 500


def _user(uid: int = USER) -> SimpleNamespace:
    return SimpleNamespace(user_id=uid, token_type="user")


class _BlockingDispatcher:
    """Dispatcher that parks every MESSAGE_ACK fan-out until released."""

    def __init__(self):
        self.started = 0
        self.release = asyncio.Event()

    async def dispatch_event(self, event, user_ids):
        self.started += 1
        await self.release.wait()


class _Manager:
    def get_participant_ids(self, channel_id):
        return [OTHER]

    def mark_read_bulk(self, user_id, items):
        return {cid: 1 for cid, _ in items}


class _Messaging:
    def get_manager(self):
        return _Manager()


class _Servers:
    """Genuine DM: no backing channel and no alias, so the view gate passes."""

    def get_channel(self, channel_id, user_id):
        return None

    def channel_exists(self, channel_id):
        return False

    def get_channel_by_conversation(self, conversation_id):
        return None


def _wire(monkeypatch, cap: int) -> _BlockingDispatcher:
    dispatcher = _BlockingDispatcher()
    monkeypatch.setattr(api_module, "get_messaging", lambda: _Messaging())
    monkeypatch.setattr(api_module, "get_servers", lambda: _Servers())
    monkeypatch.setattr(api_module, "get_notifications", lambda: None)
    monkeypatch.setattr(api_module, "get_db", lambda: None)
    monkeypatch.setattr(
        core_messaging,
        "get_user_message_settings",
        lambda uid: SimpleNamespace(read_receipts_enabled=True),
    )
    monkeypatch.setattr(core_messaging, "mark_read", lambda uid, cid, mid: 1)
    # The block gate has its own suite; keep this test on the registry path.
    monkeypatch.setattr(rr, "_filter_blocked_dm_ack_recipients", lambda actor, ids: ids)
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: dispatcher)
    monkeypatch.setattr(
        rr,
        "_read_receipt_tasks",
        BoundedTaskRegistry("Read receipt ack", max_pending=cap),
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
async def test_single_ack_fanout_is_registered_and_reaped(monkeypatch) -> None:
    dispatcher = _wire(monkeypatch, cap=4)
    registry = rr._read_receipt_tasks

    await rr.acknowledge_messages(str(CID), message_id=None, current_user=_user())

    assert registry.pending == 1
    assert dispatcher.started == 0, "the ack must not wait for the fan-out"

    dispatcher.release.set()
    await _drain(registry)

    assert dispatcher.started == 1
    assert registry.pending == 0


@pytest.mark.asyncio
async def test_single_ack_burst_is_shed_at_the_cap_instead_of_growing(
    monkeypatch,
) -> None:
    dispatcher = _wire(monkeypatch, cap=4)
    registry = rr._read_receipt_tasks

    for _ in range(registry.max_pending + 3):
        await rr.acknowledge_messages(str(CID), message_id=None, current_user=_user())

    # Blocked fan-out tasks pile up only to the cap; the rest are shed.
    assert registry.pending == registry.max_pending
    assert registry.dropped == 3

    dispatcher.release.set()
    await _drain(registry)

    assert registry.pending == 0
    assert dispatcher.started == registry.max_pending


@pytest.mark.asyncio
async def test_bulk_ack_burst_is_shed_at_the_cap_instead_of_growing(
    monkeypatch,
) -> None:
    dispatcher = _wire(monkeypatch, cap=4)
    registry = rr._read_receipt_tasks

    body = {str(1000 + i): None for i in range(registry.max_pending + 3)}
    await rr.acknowledge_messages_bulk(body, current_user=_user())

    # One fan-out per marked channel: capped in aggregate, the rest shed.
    assert registry.pending == registry.max_pending
    assert registry.dropped == 3

    dispatcher.release.set()
    await _drain(registry)

    assert registry.pending == 0
    assert dispatcher.started == registry.max_pending
