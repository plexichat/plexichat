"""Regression: bulk-ACK notification writes must not be one per channel.

BEFORE: ``POST /channels/ack/bulk`` called ``notifications.mark_channel_read``
once per acknowledged channel. Each call ran its own grouped SELECT,
``read = 1`` UPDATE, counter decrement and NOTIFICATION_UPDATE dispatch.
AFTER: ``mark_channels_read_bulk`` resolves all channels with one grouped read,
one owner-scoped UPDATE and one batched counter write, preserving the persisted
flags/counters and the per-channel event behaviour.
"""

import pytest

pytestmark = [pytest.mark.notifications, pytest.mark.unit]


class _CountingDB:
    """Delegate to the real DB while recording emitted statements."""

    def __init__(self, real):
        self._real = real
        self.fetch_all_calls = []
        self.execute_calls = []
        self.execute_many_calls = []

    def __getattr__(self, name):
        return getattr(self._real, name)

    def fetch_all(self, query, params=None):
        self.fetch_all_calls.append(" ".join(query.split()))
        return self._real.fetch_all(query, params)

    def execute(self, query, params=None, **kwargs):
        self.execute_calls.append(" ".join(query.split()))
        return self._real.execute(query, params, **kwargs)

    def execute_many(self, query, params_list, **kwargs):
        self.execute_many_calls.append((" ".join(query.split()), len(params_list)))
        return self._real.execute_many(query, params_list, **kwargs)


def _seed(
    notification_manager, messaging_manager, users_with_server, user_pool, channels
):
    """Create one unread mention notification per distinct conversation."""
    owner, sender, recipient, server, channel, servers, _messaging, _notifications = (
        users_with_server
    )
    notification_manager._servers = servers
    conversations = []
    for index, channel_id in enumerate(channels):
        # A DM is de-duplicated by participant pair, so use a different
        # sender per channel to get distinct conversation counter rows.
        author = sender if index == 0 else user_pool.get_user()
        dm = messaging_manager.create_dm(author.id, recipient.id)
        conversations.append(dm.id)
        content = f"<@{recipient.id}> bulk {index}"
        message = messaging_manager.send_message(author.id, dm.id, content)
        notification_manager.create_notifications_for_message(
            author_id=author.id,
            message_id=message.id,
            conversation_id=dm.id,
            content=content,
            server_id=server.id,
            channel_id=channel_id,
        )
    # A foreign user's counter row sharing one conversation must never change.
    notification_manager._db.execute(
        "INSERT INTO notif_unread "
        "(id, user_id, conversation_id, server_id, channel_id, "
        " unread_count, mention_count, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (6_750_000, owner.id, conversations[0], server.id, channels[0], 5, 5, 1000),
    )
    return recipient.id, owner.id


def test_bulk_channel_read_batches_writes_and_persists_values(
    notification_manager, messaging_manager, users_with_server, user_pool
):
    (
        owner,
        sender,
        recipient,
        server,
        base_channel,
        servers,
        _messaging,
        _notifications,
    ) = users_with_server
    channels = [base_channel.id + 101, base_channel.id + 102, base_channel.id + 103]
    uid, foreign_id = _seed(
        notification_manager, messaging_manager, users_with_server, user_pool, channels
    )
    db = notification_manager._db

    totals_before = notification_manager.get_unread_totals(uid)
    assert totals_before.unread_count == len(channels)
    assert totals_before.mention_count == len(channels)

    spy = _CountingDB(db)
    notification_manager._db = spy
    try:
        counts = notification_manager.mark_channels_read_bulk(uid, channels)
    finally:
        notification_manager._db = db

    assert counts == {channel: 1 for channel in channels}
    read_updates = [q for q in spy.execute_calls if "SET read = 1" in q]
    assert len(read_updates) == 1
    assert len(spy.execute_many_calls) == 1

    rows = db.fetch_all(
        "SELECT channel_id, read FROM notif_notifications "
        "WHERE user_id = ? ORDER BY channel_id",
        (uid,),
    )
    assert len(rows) == len(channels)
    assert [int(row["read"]) for row in rows] == [1, 1, 1]

    counters = db.fetch_all(
        "SELECT unread_count, mention_count FROM notif_unread "
        "WHERE user_id = ? ORDER BY conversation_id",
        (uid,),
    )
    assert len(counters) == len(channels)
    assert all(
        int(row["unread_count"]) == 0 and int(row["mention_count"]) == 0
        for row in counters
    )

    foreign = db.fetch_one(
        "SELECT unread_count, mention_count FROM notif_unread WHERE user_id = ?",
        (foreign_id,),
    )
    assert int(foreign["unread_count"]) == 5
    assert int(foreign["mention_count"]) == 5
