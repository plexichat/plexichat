"""Regression: the cross-channel notifications LIST re-authorizes every
channel-scoped row against the caller's LIVE channel view before serializing
its private content preview / deep link.

``GET /users/@me/notifications`` is authorized by the caller's user token and
its query is owner-scoped, but each row carries a message content preview and
a channel deep link. A member denied ``channels.view`` on a channel (kick,
role revoke, channel override after the mention was created) still received
that channel's notification content from the list. The creation-time and
push-delivery re-checks are snapshots and do not protect this read-time
serialization boundary. Fail closed when no permission authority is available.
"""

import asyncio
from types import SimpleNamespace

import pytest

import src.api.routes.notifications as notif_route

pytestmark = pytest.mark.unit

PRIVATE_BODY = "private-channel-body-marker-sec-zb131"
ALLOWED_BODY = "allowed-channel-body-marker-sec-zb131"
SERVER = 13100
ALLOWED_CHANNEL = 131
DENIED_CHANNEL = 132
USER = 3131
AUTHOR = 99


class _Servers:
    """Authority whose verdict can change after the notification is created."""

    def __init__(self, allowed):
        self.allowed = set(allowed)

    def has_permission(self, uid, sid, permission, cid=None):
        return (
            uid == USER
            and sid == SERVER
            and permission == "channels.view"
            and cid in self.allowed
        )


def _notif(nid, *, channel, body, server=SERVER, conversation=999):
    return SimpleNamespace(
        id=nid,
        user_id=USER,
        author_id=AUTHOR,
        server_id=server,
        channel_id=channel,
        conversation_id=conversation,
        message_id=nid + 5000,
        mention_type=SimpleNamespace(value="user"),
        content_preview=body,
        read=False,
        created_at=1_700_000_000,
    )


def _dm_notif(nid, body):
    return SimpleNamespace(
        id=nid,
        user_id=USER,
        author_id=AUTHOR,
        server_id=None,
        channel_id=None,
        conversation_id=8888,
        message_id=nid + 5000,
        mention_type=SimpleNamespace(value="user"),
        content_preview=body,
        read=False,
        created_at=1_700_000_000,
    )


def _call_route(rows, servers):
    fake_mod = SimpleNamespace(
        get_notifications=lambda uid, **kw: list(rows),
        get_unread_totals=lambda uid: SimpleNamespace(
            mention_count=0, unread_count=0
        ),
    )
    orig_notif = notif_route.api.get_notifications
    orig_servers = notif_route.api.get_servers
    notif_route.api.get_notifications = lambda: fake_mod
    notif_route.api.get_servers = lambda: servers
    try:
        return asyncio.run(
            notif_route.get_notifications(
                limit=20,
                unread_only=False,
                current_user=SimpleNamespace(user_id=USER, token_type="user"),
            )
        )
    finally:
        notif_route.api.get_notifications = orig_notif
        notif_route.api.get_servers = orig_servers


def _previews(response):
    return [n.content_preview for n in response.notifications]


def test_notification_list_drops_channel_denied_viewer():
    """A member denied channels.view must not get that channel's preview."""
    response = _call_route(
        [
            _notif(1, channel=ALLOWED_CHANNEL, body=ALLOWED_BODY),
            _notif(2, channel=DENIED_CHANNEL, body=PRIVATE_BODY),
        ],
        _Servers({ALLOWED_CHANNEL}),
    )
    previews = _previews(response)
    assert PRIVATE_BODY not in previews, (
        "notification list leaked a private-channel content preview to a "
        "recipient whose channels.view was revoked after creation"
    )
    assert ALLOWED_BODY in previews


def test_notification_list_fails_closed_without_permission_authority():
    """No channel permission authority => no channel-scoped preview rows."""
    response = _call_route(
        [_notif(2, channel=DENIED_CHANNEL, body=PRIVATE_BODY)],
        None,
    )
    assert PRIVATE_BODY not in _previews(response)
    assert response.notifications == []


def test_notification_list_keeps_dm_rows_without_channel_scope():
    """DM/group rows have no channel to re-check; serialization is unchanged."""
    response = _call_route([_dm_notif(3, "dm-body-marker")], None)
    assert "dm-body-marker" in _previews(response)
