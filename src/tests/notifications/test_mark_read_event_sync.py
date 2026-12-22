"""Mark-read is one state transition and one sync event, never two.

The ``NOTIFICATION_UPDATE`` websocket event is what tells a user's OTHER
devices that a notification was read; the unread counters are the badge. A
repeated mark-read must neither decrement the counters twice nor emit a
second event for the same transition, or every device replaying the action
double-applies it. The same event contract is pinned for the bulk read paths
(mark-all, channel) so a read on one device stays observable everywhere.
"""

import pytest

from src.core.events.types import EventType
from src.core.notifications.models import MentionType

pytestmark = [pytest.mark.notifications]


def _create_mention(notification_manager, messaging_manager, two_users, content):
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    msg = messaging_manager.send_message(user1.id, dm.id, content)
    notifs = notification_manager.create_notifications_for_message(
        author_id=user1.id,
        message_id=msg.id,
        conversation_id=dm.id,
        content=msg.content,
    )
    assert notifs, "mention should have produced a notification"
    return user2, dm, notifs


def test_mark_read_emits_one_update_then_none(
    notification_manager, messaging_manager, two_users
):
    user2, _dm, notifs = _create_mention(
        notification_manager, messaging_manager, two_users, f"<@{two_users[1].id}> hi"
    )
    target = notifs[0]
    events = []
    notification_manager._dispatch_notification_event = (
        lambda user_id, event_type, data: events.append((user_id, event_type, data))
    )

    assert notification_manager.mark_notification_read(user2.id, target.id) is True
    assert events == [
        (
            user2.id,
            EventType.NOTIFICATION_UPDATE,
            {"id": str(target.id), "read": True},
        )
    ], "the transition must sync exactly once to the user's other devices"

    assert notification_manager.mark_notification_read(user2.id, target.id) is True
    assert len(events) == 1, "a repeated mark-read must not re-emit the sync event"


def test_mark_all_read_emits_one_all_read_and_zeroes_badges(
    notification_manager, messaging_manager, two_users
):
    user2, dm, _notifs = _create_mention(
        notification_manager, messaging_manager, two_users, f"<@{two_users[1].id}> one"
    )
    msg = messaging_manager.send_message(two_users[0].id, dm.id, f"<@{user2.id}> two")
    notification_manager.create_notifications_for_message(
        author_id=two_users[0].id,
        message_id=msg.id,
        conversation_id=dm.id,
        content=msg.content,
    )
    events = []
    notification_manager._dispatch_notification_event = (
        lambda user_id, event_type, data: events.append((user_id, event_type, data))
    )

    count = notification_manager.mark_all_read(user2.id)

    assert count >= 2
    assert events == [(user2.id, EventType.NOTIFICATION_UPDATE, {"all_read": True})]
    totals = notification_manager.get_unread_totals(user2.id)
    assert (totals.unread_count, totals.mention_count) == (0, 0)
    assert notification_manager.get_notification_feed(user2.id).unread_count == 0


def test_mark_channel_read_emits_channel_scoped_event(
    notification_manager, messaging_manager, two_users
):
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    message = messaging_manager.send_message(user1.id, dm.id, "hi")
    channel_id = 555000111
    notification_manager.create_notifications_bulk(
        user_ids=[user2.id],
        author_id=user1.id,
        message_id=message.id,
        conversation_id=dm.id,
        server_id=None,
        channel_id=channel_id,
        thread_id=None,
        mention_types={user2.id: MentionType.USER},
        content_preview="hi",
        created_at=1_000,
    )
    events = []
    notification_manager._dispatch_notification_event = (
        lambda user_id, event_type, data: events.append((user_id, event_type, data))
    )

    count = notification_manager.mark_channel_read(user2.id, channel_id)

    assert count == 1
    assert events == [
        (
            user2.id,
            EventType.NOTIFICATION_UPDATE,
            {"channel_id": str(channel_id), "all_read": True},
        )
    ]
    totals = notification_manager.get_unread_totals(user2.id)
    assert (totals.unread_count, totals.mention_count) == (0, 0)
