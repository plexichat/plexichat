"""REGRESSION: a muted channel still counts/delivers real mentions.

The muted-channel suppression in ``_should_notify_user_optimized`` used to
return False before the fan-out reached ``create_notifications_bulk``, so the
recipient got neither a notification nor a bumped mention badge. Genuine
mentions now pass the mute; regular muted traffic (direct/automod callers),
NOTHING, and every other preference stay suppressed. The end-to-end test keeps
an unmuted control recipient so it cannot pass vacuously.
"""

import uuid

import pytest

from src.core.notifications.models import (
    ChannelNotificationOverride,
    MentionType,
    NotificationLevel,
    NotificationSettings,
)

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.notifications]


def _override(user_id, level, muted_until=None):
    return ChannelNotificationOverride(
        user_id=user_id,
        channel_id=424242,
        level=level,
        muted_until=muted_until,
    )


def _gate(mgr, user_id, settings, override=None, is_mention=False):
    return mgr._should_notify_user_optimized(
        user_id,
        user_id + 1,
        987654321,
        424242,
        MentionType.USER,
        settings,
        override,
        is_mention=is_mention,
    )


class TestMutedChannelMentionGate:
    def test_mention_passes_active_channel_mute(self, notification_manager, test_user):
        settings = notification_manager.get_notification_settings(test_user.id)
        override = _override(test_user.id, NotificationLevel.MUTED)
        assert (
            _gate(
                notification_manager,
                test_user.id,
                settings,
                override,
                is_mention=True,
            )
            is True
        )

    def test_regular_muted_traffic_still_suppressed(
        self, notification_manager, test_user
    ):
        settings = notification_manager.get_notification_settings(test_user.id)
        override = _override(test_user.id, NotificationLevel.MUTED)
        assert (
            _gate(
                notification_manager,
                test_user.id,
                settings,
                override,
                is_mention=False,
            )
            is False
        )
        # Control: the same unmuted recipient is still eligible.
        assert (
            _gate(
                notification_manager,
                test_user.id,
                settings,
                None,
                is_mention=False,
            )
            is True
        )

    def test_nothing_override_still_suppresses_mentions(
        self, notification_manager, test_user
    ):
        settings = notification_manager.get_notification_settings(test_user.id)
        override = _override(test_user.id, NotificationLevel.NOTHING)
        assert (
            _gate(
                notification_manager,
                test_user.id,
                settings,
                override,
                is_mention=True,
            )
            is False
        )

    def test_global_mute_keeps_non_mention_calls_suppressed(
        self, notification_manager, test_user
    ):
        notification_manager.update_notification_settings(
            test_user.id, level=NotificationLevel.MUTED
        )
        settings = notification_manager.get_notification_settings(test_user.id)
        assert (
            _gate(
                notification_manager,
                test_user.id,
                settings,
                None,
                is_mention=False,
            )
            is False
        )

    def test_expired_channel_mute_still_allows(self, notification_manager, test_user):
        settings = notification_manager.get_notification_settings(test_user.id)
        expired = notification_manager._get_timestamp() - 3_600_000
        override = _override(
            test_user.id, NotificationLevel.MUTED, muted_until=expired
        )
        assert (
            _gate(
                notification_manager,
                test_user.id,
                settings,
                override,
                is_mention=False,
            )
            is True
        )


@pytest.fixture
def wired_notifications(modules):
    """Attach the server/presence dependencies the fan-out gates rely on."""
    mgr = modules.notifications
    mgr._servers = modules.servers
    mgr._presence = modules.presence
    mgr._relationships = modules.relationships
    return mgr


def _user(modules, name):
    return modules.auth.register(
        username=f"{name}_{uuid.uuid4().hex[:8]}",
        email=f"{name}_{uuid.uuid4().hex[:6]}@example.com",
        password="TestPass123!",
    )


def test_muted_channel_mention_creates_notification_and_bumps_badge(
    modules, wired_notifications, db
):
    owner = _user(modules, "muteowner")
    muted = _user(modules, "mutemember")
    control = _user(modules, "mutecontrol")
    server = modules.servers.create_server(owner.id, f"Mute Server {uuid.uuid4().hex[:6]}")
    channel = modules.servers.create_channel(
        user_id=owner.id,
        server_id=server.id,
        name="general",
        channel_type=modules.servers.ChannelType.TEXT,
    )
    conv_id = modules.servers.get_channel_conversation_id(channel.id)
    for member in (muted, control):
        modules.servers.add_member(server.id, member.id)

    wired_notifications.set_channel_override(
        muted.id, channel.id, NotificationLevel.MUTED
    )

    content = f"hi <@{muted.id}> <@{control.id}>"
    msg = modules.messaging.send_message(owner.id, conv_id, content)
    notifs = wired_notifications.create_notifications_for_message(
        message_id=msg.id,
        author_id=owner.id,
        conversation_id=conv_id,
        content=content,
        server_id=server.id,
        channel_id=channel.id,
    )

    notified = {n.user_id for n in notifs}
    assert control.id in notified, "control proves the fan-out actually ran"
    assert muted.id in notified, "a muted channel must still count mentions"

    row = db.fetch_one(
        "SELECT mention_count FROM notif_unread "
        "WHERE user_id = ? AND conversation_id = ?",
        (muted.id, conv_id),
    )
    assert row is not None, "mention badge row must exist for the muted recipient"
    assert int(row["mention_count"]) >= 1, "mention counter must bump"
