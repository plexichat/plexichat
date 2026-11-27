"""Regression: device-push delivery re-authorizes recipients against LIVE
channel access.

A mention / @here / @everyone fan-out runs on the notification dispatcher and
hands its notification batch to a *separate* queued push-delivery job. The
recipient set in that batch is a snapshot: between creation and device delivery
a member can be kicked, lose a role, or have channels.view revoked. Previously
``deliver_push_notifications`` sent each snapshot recipient a push payload
carrying the private content preview with no live access check. This module
pins the fail-closed re-check at the delivery boundary.
"""

from types import SimpleNamespace

import pytest

import src.core.notifications.manager.push as notif_push

pytestmark = pytest.mark.unit

PRIVATE_BODY = "private-channel-body-marker"
SERVER = 700
CHANNEL = 42
AUTHOR = 1
ALLOWED = 2
DENIED = 3


class _PushManager:
    def __init__(self):
        self.sent = []

    def get_user_tokens_bulk(self, user_ids):
        return {
            uid: [{"token": "u%d-d0" % uid, "platform": "android"}]
            for uid in user_ids
        }

    def send_push(self, **kwargs):
        self.sent.append(kwargs)
        return 1


class _Servers:
    """Authority whose verdict can change after the notification is created."""

    def __init__(self, allowed):
        self.allowed = set(allowed)

    def has_permission(self, uid, sid, permission, cid=None):
        return (
            uid in self.allowed
            and permission == "channels.view"
            and (cid is None or cid == CHANNEL)
        )


class _Harness(notif_push.PushMixin):
    def __init__(self, manager, servers):
        self._manager = manager
        self._servers = servers
        self._db = SimpleNamespace(
            fetch_all=lambda *a, **k: [],
            fetch_one=lambda *a, **k: None,
            execute=lambda *a, **k: None,
        )

    def _get_push_manager(self):
        return self._manager

    def _get_push_sender_names(self, author_ids):
        return {}

    def _get_push_unread_mention_counts(self, user_ids):
        return {}

    def _build_push_payload(self, notification, *, sender_name, badge_count):
        return SimpleNamespace(
            user_id=notification.user_id,
            title="t",
            body=notification.content_preview,
            data={},
            badge_count=badge_count,
            sound="default",
            priority="high",
        )


def _notif(uid, *, server=SERVER, channel=CHANNEL, conversation=99):
    return SimpleNamespace(
        id=1000 + uid,
        user_id=uid,
        author_id=AUTHOR,
        server_id=server,
        channel_id=channel,
        conversation_id=conversation,
        content_preview=PRIVATE_BODY,
    )


def _deliver(notifications, servers):
    manager = _PushManager()
    harness = _Harness(manager, servers)
    delivered = harness.deliver_push_notifications(notifications)
    return delivered, manager.sent


def test_push_delivery_drops_recipient_who_lost_channel_view():
    """A revoked viewer must not get a push carrying the private body."""
    delivered, sent = _deliver(
        [_notif(ALLOWED), _notif(DENIED)], _Servers({ALLOWED})
    )
    users = [s["user_id"] for s in sent]
    assert DENIED not in users, (
        "a mention push carrying the private channel body was delivered to a "
        "recipient whose channels.view was revoked after notification creation"
    )
    assert ALLOWED in users
    assert delivered == 1


def test_push_delivery_fails_closed_without_permission_authority():
    """No channel permission source => no channel-scoped device push."""
    delivered, sent = _deliver([_notif(DENIED)], None)
    assert delivered == 0
    assert sent == []


def test_push_delivery_keeps_authorized_recipient():
    """Positive control: a viewer who still has access gets their push."""
    delivered, sent = _deliver([_notif(ALLOWED)], _Servers({ALLOWED}))
    assert delivered == 1
    assert [s["user_id"] for s in sent] == [ALLOWED]
    assert PRIVATE_BODY in sent[0]["body"]


def test_push_delivery_keeps_dm_notifications_without_channel_scope():
    """DM notifications have no channel to re-check; delivery is unchanged."""
    delivered, sent = _deliver(
        [_notif(ALLOWED, server=None, channel=None)], None
    )
    assert delivered == 1
    assert [s["user_id"] for s in sent] == [ALLOWED]
