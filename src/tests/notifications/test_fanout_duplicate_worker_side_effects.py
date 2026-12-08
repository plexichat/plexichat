"""A duplicated notification fan-out must credit only the rows it persisted.

``create_notifications_bulk`` first checks which recipients already have a row
for the message, then inserts the rest with ``INSERT OR IGNORE`` under
``UNIQUE(user_id, message_id)``. The check is not a claim: two workers that
race on the same message (a retried send, a replayed event, two nodes running
the same hook) can both see an empty set and both proceed. Exactly one insert
then wins per recipient, but the losing worker used to keep going with its
in-memory list: it bumped the unread/mention counters a second time,
dispatched a NOTIFICATION_CREATE frame carrying a notification id that was
never persisted, and queued a push for that phantom id -- which the shared
push-delivery claim could not deduplicate because the id differed.

The fan-out now resolves its own ids after the batched insert and applies
those side effects only to rows it actually persisted. This test models the
race by making the second worker's pre-insert check stale (it runs before the
first worker's insert is visible), exactly as an interleaved sibling would.
"""

import pytest

from src.core.notifications.models import MentionType

pytestmark = [pytest.mark.notifications]


def test_duplicate_fanout_credits_only_persisted_rows(
    notification_manager, messaging_manager, two_users
):
    mgr = notification_manager
    author, recipient = two_users
    conv = messaging_manager.create_group(
        owner_id=author.id,
        name="duplicate fan-out",
        participant_ids=[recipient.id],
    )
    message = messaging_manager.send_message(author.id, conv.id, "hello")

    # Two workers race: the second one's existence check runs before the first
    # worker's insert commits, so both believe the recipient has no row yet.
    real_existing = mgr._existing_notification_users
    checks = {"n": 0}

    def stale_existing(message_id):
        checks["n"] += 1
        if checks["n"] == 2:
            return set()
        return real_existing(message_id)

    mgr._existing_notification_users = stale_existing

    dispatched = []
    pushed = []
    mgr._dispatch_notification_events_bulk = lambda entries: dispatched.extend(entries)
    mgr._queue_push_delivery = lambda results: pushed.extend(results)

    kwargs = dict(
        user_ids=[recipient.id],
        author_id=author.id,
        message_id=message.id,
        conversation_id=conv.id,
        server_id=None,
        channel_id=None,
        thread_id=None,
        mention_types={recipient.id: MentionType.USER},
        content_preview="hi",
        created_at=1_000,
    )
    mgr.create_notifications_bulk(**kwargs)
    mgr.create_notifications_bulk(**kwargs)

    rows = mgr._db.fetch_all(
        "SELECT id FROM notif_notifications WHERE user_id = ? AND message_id = ?",
        (recipient.id, message.id),
    )
    totals = mgr.get_unread_totals(recipient.id)

    assert len(rows) == 1
    # One mention means one unread and one mention, not one per racing worker.
    assert (totals.unread_count, totals.mention_count) == (1, 1)
    # Only the persisted row may be announced or pushed, exactly once.
    assert [entry[0] for entry in dispatched] == [recipient.id]
    assert [notif.id for notif in pushed] == [rows[0]["id"]]
