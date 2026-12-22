"""Work-count regression: a message with no mention tokens costs no fan-out DB reads.

``NotificationCreatorMixin.create_notifications`` used to resolve the author's
blocked-user set (a cached two-way UNION plus an authoritative reverse lookup)
before it looked at the mentions at all. Every ordinary message -- the common
case: no ``@user``/``@role``/``@everyone``/``@here``/channel token -- therefore
paid two database round trips on the notification background consumer for a
fan-out that could never produce a recipient.

Asserts are scalar work counts: the fan-out for a plain message must issue no
SQL at all (and never consult the relationship block list), while a message
that does carry a mention must still resolve and create its notification.
"""

import uuid

import pytest


class _QueryCounter:
    """Count statements issued through a database handle while delegating."""

    def __init__(self, db):
        self.queries = []
        self._db = db
        self._real = {
            name: getattr(db, name)
            for name in ("fetch_one", "fetch_all", "execute", "execute_many")
        }

    def __getattr__(self, name):
        return getattr(self._db, name)

    def install(self):
        for name, real in self._real.items():

            def wrapper(query, params=None, _real=real, _name=name, **kwargs):
                self.queries.append(" ".join(str(query).split())[:120])
                return _real(query, params, **kwargs)

            setattr(self._db, name, wrapper)

    def uninstall(self):
        for name, real in self._real.items():
            setattr(self._db, name, real)


@pytest.mark.notifications
def test_plain_message_fanout_issues_no_db_reads(
    db,
    auth_manager,
    server_manager,
    rel_manager,
    notification_manager,
    messaging_manager,
):
    tag = uuid.uuid4().hex[:8]
    owner = auth_manager.register(
        username=f"wq_owner_{tag}",
        email=f"wq_owner_{tag}@example.com",
        password="TestPass123!",
    )
    server = server_manager.create_server(owner.id, f"wq server {tag}")
    channel = server_manager.create_channel(
        user_id=owner.id,
        server_id=server.id,
        name="general",
        channel_type=server_manager.ChannelType.TEXT,
    )
    member = auth_manager.register(
        username=f"wq_member_{tag}",
        email=f"wq_member_{tag}@example.com",
        password="TestPass123!",
    )
    server_manager.add_member(server.id, member.id)
    conv = messaging_manager.create_group(
        owner_id=owner.id, name=f"wq conv {tag}", participant_ids=[member.id]
    )
    msg = messaging_manager.send_message(
        owner.id, conv.id, "plain message, no mentions"
    )

    notification_manager._servers = server_manager
    notification_manager._relationships = rel_manager
    notification_manager._presence = None

    blocked_calls = []
    real_blocked = rel_manager.get_all_blocked_ids

    def blocked(uid):
        blocked_calls.append(uid)
        return real_blocked(uid)

    rel_manager.get_all_blocked_ids = blocked
    counter = _QueryCounter(db)
    try:
        counter.install()
        created = notification_manager.create_notifications(
            message_id=msg.id,
            author_id=owner.id,
            conversation_id=conv.id,
            content="plain message, no mentions",
            server_id=server.id,
            channel_id=channel.id,
        )
    finally:
        counter.uninstall()
        rel_manager.get_all_blocked_ids = real_blocked

    assert created == []
    assert blocked_calls == [], "plain message must not resolve a block list"
    assert counter.queries == [], (
        "plain message fan-out must issue no SQL; got: " + repr(counter.queries)
    )


@pytest.mark.notifications
def test_mention_fanout_still_creates_notification(
    db,
    auth_manager,
    server_manager,
    rel_manager,
    notification_manager,
    messaging_manager,
):
    tag = uuid.uuid4().hex[:8]
    owner = auth_manager.register(
        username=f"wq_owner2_{tag}",
        email=f"wq_owner2_{tag}@example.com",
        password="TestPass123!",
    )
    server = server_manager.create_server(owner.id, f"wq server2 {tag}")
    channel = server_manager.create_channel(
        user_id=owner.id,
        server_id=server.id,
        name="general",
        channel_type=server_manager.ChannelType.TEXT,
    )
    member = auth_manager.register(
        username=f"wq_member2_{tag}",
        email=f"wq_member2_{tag}@example.com",
        password="TestPass123!",
    )
    server_manager.add_member(server.id, member.id)
    conv = messaging_manager.create_group(
        owner_id=owner.id, name=f"wq conv2 {tag}", participant_ids=[member.id]
    )
    content = f"hello <@{member.id}>"
    msg = messaging_manager.send_message(owner.id, conv.id, content)

    notification_manager._servers = server_manager
    notification_manager._relationships = rel_manager
    notification_manager._presence = None

    created = notification_manager.create_notifications(
        message_id=msg.id,
        author_id=owner.id,
        conversation_id=conv.id,
        content=content,
        server_id=server.id,
        channel_id=channel.id,
    )

    assert [n.user_id for n in created] == [member.id]
