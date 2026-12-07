"""Query-count guard for the push delivery live-access re-check.

Device push is queued for a whole notification fan-out, so
``_filter_push_recipients_by_live_access`` is handed up to
``PUSH_DELIVERY_BATCH_LIMIT`` notifications at once. It used to ask
``servers.has_permission`` once per recipient; on a cold permission snapshot
each call re-reads the server owner, the member row, the member's roles and the
channel overrides, so the re-check grew linearly with the audience.

The servers module already exposes ``get_channel_view_user_ids`` -- the
set-based resolver with documented verdict parity used by the notification
create and websocket fan-outs. These tests pin that the push boundary resolves
each (server, channel) group in ONE bulk call, that the per-recipient verdicts
(and the fail-closed rules) are unchanged, and that a legacy authority without
the bulk API keeps the exact old gate.
"""

from types import SimpleNamespace

import pytest

import src.core.notifications.manager.push as notif_push

pytestmark = pytest.mark.unit

PRIVATE_BODY = "private-channel-body-marker"
SERVER = 700
AUTHOR = 1


class _PushManager:
    def __init__(self):
        self.sent = []

    def get_user_tokens_bulk(self, user_ids):
        return {
            uid: [{"token": "u%d-d0" % uid, "platform": "android"}] for uid in user_ids
        }

    def send_push(self, **kwargs):
        self.sent.append(kwargs)
        return 1


class _Servers:
    """Permission authority that records how the audience was resolved."""

    def __init__(self, allowed, channel=42, bulk=True, bulk_error=None):
        self.allowed = set(allowed)
        self.channel = channel
        self.per_user_calls = []
        self.bulk_calls = []
        self._bulk = bulk
        self._bulk_error = bulk_error
        if bulk:
            self.get_channel_view_user_ids = self._bulk_view

    def has_permission(self, uid, sid, permission, cid=None):
        self.per_user_calls.append((uid, sid, permission, cid))
        return (
            uid in self.allowed
            and permission == "channels.view"
            and (cid is None or cid == self.channel)
        )

    def _bulk_view(self, user_ids, server_id, channel_id):
        self.bulk_calls.append((list(user_ids), server_id, channel_id))
        if self._bulk_error is not None:
            raise self._bulk_error
        return {uid for uid in user_ids if uid in self.allowed}


class _Harness(notif_push.PushMixin):
    def __init__(self, manager, servers):
        self._manager = manager
        self._servers = servers
        self._db = SimpleNamespace()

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


_NEXT_NOTIFICATION_ID = 1000


def _notif(uid, *, server=SERVER, channel=42, conversation=99):
    global _NEXT_NOTIFICATION_ID
    _NEXT_NOTIFICATION_ID += 1
    return SimpleNamespace(
        id=_NEXT_NOTIFICATION_ID,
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


def test_live_access_check_is_one_bulk_call_for_the_whole_audience():
    """25 recipients on one channel cost ONE resolver call, not 25."""
    recipients = list(range(100, 125))
    servers = _Servers(set(recipients))

    delivered, sent = _deliver([_notif(uid) for uid in recipients], servers)

    assert delivered == len(recipients)
    assert [s["user_id"] for s in sent] == recipients
    assert servers.bulk_calls == [(recipients, SERVER, 42)]
    assert servers.per_user_calls == []


def test_live_access_batch_drops_recipients_who_lost_channel_view():
    allowed = 2
    servers = _Servers({allowed})

    delivered, sent = _deliver([_notif(allowed), _notif(3)], servers)

    assert delivered == 1
    assert [s["user_id"] for s in sent] == [allowed]
    assert servers.per_user_calls == []


def test_live_access_batches_per_channel_group():
    """Different channels keep different verdicts (one bulk call each)."""
    servers = _Servers({1, 2}, channel=42)

    def _bulk(user_ids, server_id, channel_id):
        servers.bulk_calls.append((list(user_ids), server_id, channel_id))
        if channel_id == 43:
            # Channel 43: only user 3 may view it.
            return {3}
        return {uid for uid in user_ids if uid in servers.allowed}

    servers.get_channel_view_user_ids = _bulk

    delivered, sent = _deliver(
        [_notif(1), _notif(2, channel=43), _notif(3, channel=43)], servers
    )

    assert delivered == 2
    assert [s["user_id"] for s in sent] == [1, 3]
    assert [c[2] for c in servers.bulk_calls] == [42, 43]
    assert servers.bulk_calls[0][0] == [1]
    assert servers.bulk_calls[1][0] == [2, 3]
    assert servers.per_user_calls == []


def test_bulk_resolver_failure_fails_closed():
    servers = _Servers({1}, bulk_error=RuntimeError("permission store down"))

    delivered, sent = _deliver([_notif(1)], servers)

    assert delivered == 0
    assert sent == []
    assert servers.per_user_calls == []


def test_legacy_authority_without_bulk_api_keeps_per_user_gate():
    servers = _Servers({1, 2}, bulk=False)

    delivered, sent = _deliver([_notif(1), _notif(2), _notif(3)], servers)

    assert delivered == 2
    assert sorted(s["user_id"] for s in sent) == [1, 2]
    assert len(servers.per_user_calls) == 3


def test_dm_notifications_pass_through_and_order_is_preserved():
    servers = _Servers({2})

    delivered, sent = _deliver(
        [_notif(1, server=None, channel=None), _notif(2), _notif(3)], servers
    )

    assert delivered == 2
    assert [s["user_id"] for s in sent] == [1, 2]


def test_non_integer_recipient_is_denied_in_bulk_path():
    """A bool/str recipient never gets int-laundered onto a real verdict."""
    servers = _Servers({1})

    delivered, sent = _deliver([_notif(True), _notif("1"), _notif(1)], servers)

    assert delivered == 1
    assert [s["user_id"] for s in sent] == [1]
    assert servers.bulk_calls == [([1], SERVER, 42)]
