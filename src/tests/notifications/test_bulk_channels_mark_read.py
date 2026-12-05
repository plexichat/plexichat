"""Regression: bulk-ACK must mark channel notifications read in bounded queries.

The bulk-ACK route used to loop over the acknowledged channels and call
``mark_channel_read`` once per channel. Each call issued its own grouped SELECT
plus scoped UPDATE plus counter-decrement SELECT/execute_many, so a bulk ACK
over N channels paid roughly 4N database round trips just to flip notification
rows to read.

The fix adds ``mark_channels_read(user_id, channel_ids)`` which flips every
owner-scoped, still-unread notification for the whole channel set with bounded
chunked UPDATEs and one batched counter decrement. These tests pin the query
count, the resulting state, owner scoping and strict-integer validation.
"""

import pytest

pytestmark = [pytest.mark.notifications, pytest.mark.unit]

N_CHANNELS = 12


class _QuerySpy:
    """Delegate to the real DB while recording every statement."""

    def __init__(self, real):
        self._real = real
        self.calls = []

    def __getattr__(self, name):
        return getattr(self._real, name)

    def fetch_one(self, query, params=None):
        self.calls.append(" ".join(query.split()))
        return self._real.fetch_one(query, params)

    def fetch_all(self, query, params=None):
        self.calls.append(" ".join(query.split()))
        return self._real.fetch_all(query, params)

    def execute(self, query, params=None):
        self.calls.append(" ".join(query.split()))
        return self._real.execute(query, params)

    def execute_many(self, query, params_list):
        self.calls.append(" ".join(query.split()))
        return self._real.execute_many(query, params_list)


def _seed(db, messaging_manager, sender_id, recipient_id, channels):
    """One unread notification per channel (distinct real messages, one DM)."""
    dm = messaging_manager.create_dm(sender_id, recipient_id)
    messages = [
        messaging_manager.send_message(sender_id, dm.id, f"bulk-read {index}")
        for index in range(len(channels))
    ]
    for index, (channel_id, msg) in enumerate(zip(channels, messages)):
        nid = msg.id + 10_000_000
        db.execute(
            "INSERT INTO notif_notifications "
            "(id, user_id, sender_id, message_id, conversation_id, server_id, "
            "channel_id, mention_type, content_preview, read, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'user', 'hi', 0, ?)",
            (
                nid,
                recipient_id,
                sender_id,
                msg.id,
                dm.id,
                8_000,
                channel_id,
                1_000,
            ),
        )
    db.execute(
        "INSERT INTO notif_unread "
        "(id, user_id, conversation_id, unread_count, mention_count, updated_at) "
        "VALUES (?, ?, ?, ?, ?, 1000)",
        (dm.id + 20_000_000, recipient_id, dm.id, len(channels), len(channels)),
    )


def test_bulk_mark_channels_read_query_count_is_bounded(
    notification_manager, db, messaging_manager, two_users
):
    """Flipping N channels must not cost O(N) queries."""
    sender, recipient = two_users
    channels = [900_000 + i for i in range(N_CHANNELS)]
    _seed(db, messaging_manager, sender.id, recipient.id, channels)

    real_db = notification_manager._db
    spy = _QuerySpy(real_db)
    notification_manager._db = spy
    try:
        marked = notification_manager.mark_channels_read(recipient.id, channels)
    finally:
        notification_manager._db = real_db

    assert marked == N_CHANNELS
    # The batched path uses a handful of statements regardless of N; the old
    # per-channel loop would have issued >= N grouped SELECTs alone (4N total).
    assert len(spy.calls) <= 8, spy.calls

    rows = db.fetch_all(
        "SELECT user_id, read FROM notif_notifications WHERE channel_id IN "
        f"({','.join('?' for _ in channels)}) ORDER BY id",
        tuple(channels),
    )
    assert len(rows) == N_CHANNELS
    assert all(row["read"] == 1 for row in rows)
    assert all(row["user_id"] == recipient.id for row in rows)
    totals = notification_manager.get_unread_totals(recipient.id)
    assert (totals.unread_count, totals.mention_count) == (0, 0)


def test_bulk_mark_channels_read_preserves_owner_scoping(
    notification_manager, db, messaging_manager, two_users
):
    """A foreign user's notification in a targeted channel stays unread."""
    sender, recipient = two_users
    channels = [900_000 + i for i in range(N_CHANNELS)]
    _seed(db, messaging_manager, sender.id, recipient.id, channels)

    # Give the sender their own notification in one of the targeted channels.
    dm = messaging_manager.create_dm(sender.id, recipient.id)
    msg = messaging_manager.send_message(recipient.id, dm.id, "foreign")
    foreign_nid = msg.id + 30_000_000
    db.execute(
        "INSERT INTO notif_notifications "
        "(id, user_id, sender_id, message_id, conversation_id, server_id, "
        "channel_id, mention_type, content_preview, read, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 'user', 'hi', 0, ?)",
        (
            foreign_nid,
            sender.id,
            recipient.id,
            msg.id,
            dm.id,
            8_000,
            channels[0],
            1_000,
        ),
    )

    marked = notification_manager.mark_channels_read(recipient.id, channels)
    assert marked == N_CHANNELS

    foreign = db.fetch_one(
        "SELECT read FROM notif_notifications WHERE id = ?", (foreign_nid,)
    )
    assert foreign["read"] == 0


def test_bulk_mark_channels_read_rejects_non_int_ids(notification_manager, two_users):
    """Strict-int: bool/str ids are rejected, not stringified into SQL."""
    sender, recipient = two_users
    with pytest.raises(ValueError):
        notification_manager.mark_channels_read(recipient.id, ["900000"])
    with pytest.raises(ValueError):
        notification_manager.mark_channels_read(recipient.id, [True])
