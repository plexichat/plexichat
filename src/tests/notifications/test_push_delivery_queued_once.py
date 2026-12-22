"""The push batch for one notification set is queued exactly once.

Device push is how a DISCONNECTED user is reached, and the fan-out can ask for
delivery of the same persisted notification rows more than once (a retried
send, a replayed event, the websocket path plus an explicit caller). The
background submit is keyed by the exact notification set, so identical batches
must collapse to one queued delivery while distinct batches still queue.
"""

import pytest

from src.core.notifications import background
from src.core.notifications.models import MentionType, Notification

pytestmark = [pytest.mark.notifications, pytest.mark.unit]


class _DedupingDispatcher:
    """Minimal stand-in for BoundedBackgroundDispatcher's key de-dupe."""

    def __init__(self):
        self.jobs = {}

    def submit(self, job, key=None):
        if key in self.jobs:
            return False
        self.jobs[key] = job
        return True


def _notification(nid, user_id=7):
    return Notification(
        id=nid,
        user_id=user_id,
        author_id=8,
        message_id=100 + nid,
        conversation_id=200 + nid,
        mention_type=MentionType.USER,
        content_preview="hi",
    )


@pytest.fixture
def queued(notification_manager, monkeypatch):
    dispatcher = _DedupingDispatcher()
    monkeypatch.setattr(notification_manager, "_get_push_manager", lambda: object())
    monkeypatch.setattr(background, "is_sync_notification_dispatch", lambda: False)
    monkeypatch.setattr(background, "get_notification_dispatcher", lambda: dispatcher)
    return notification_manager, dispatcher


def test_same_push_batch_is_queued_once(queued):
    manager, dispatcher = queued
    first = _notification(1)
    second = _notification(2)

    manager._queue_push_delivery([first, second])
    manager._queue_push_delivery([second, first])  # same set, different order

    assert len(dispatcher.jobs) == 1, (
        "the same notification set must not queue two device deliveries"
    )


def test_distinct_push_batches_both_queue(queued):
    manager, dispatcher = queued

    manager._queue_push_delivery([_notification(1)])
    manager._queue_push_delivery([_notification(2)])

    assert len(dispatcher.jobs) == 2


def test_sync_dispatch_delivers_without_queueing(queued, monkeypatch):
    manager, dispatcher = queued
    delivered = []
    monkeypatch.setattr(manager, "_deliver_push_safely", delivered.append)
    monkeypatch.setattr(background, "is_sync_notification_dispatch", lambda: True)

    manager._queue_push_delivery([_notification(1)])

    assert len(delivered) == 1
    assert dispatcher.jobs == {}
