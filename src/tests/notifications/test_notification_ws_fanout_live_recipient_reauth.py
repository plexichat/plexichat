"""Regression: the websocket NOTIFICATION_CREATE fan-out re-authorizes each
recipient against LIVE channel access at the delivery boundary.

A mention fan-out runs on the bounded background dispatcher, captures its
recipient set, and hands each notification to the gateway's event loop as a
``NOTIFICATION_CREATE`` frame carrying the private ``content_preview``. Those
frames are scope-less, so the gateway's live-dispatch membership gate
(``GatewayDispatcher._live_dispatch_authorized``) cannot re-check them: a
recipient kicked / denied ``channels.view`` between the fan-out snapshot and
the actual socket send still received the private body. The content-intent
gate only checks declared intents, not live membership.

This module pins a fail-closed re-check at the notification delivery boundary:
a channel-scoped preview reaches the socket only while the recipient still has
``channels.view``, and a missing/raising permission authority withholds it.
"""

import pytest

import src.api.websocket as ws_module
import src.core.notifications.manager.event as notif_event
from src.core.events.types import EventType

pytestmark = pytest.mark.unit

PRIVATE_BODY = "private-channel-body-marker"
SERVER = 700
CHANNEL = 42
AUTHOR = 1
ALLOWED = 2
DENIED = 3


class _Servers:
    """Authority whose verdict can change after the fan-out snapshot."""

    def __init__(self, allowed):
        self.allowed = set(allowed)
        self.checks = []

    def has_permission(self, uid, sid, permission, cid=None):
        self.checks.append((uid, sid, permission, cid))
        return (
            uid in self.allowed
            and permission == "channels.view"
            and (cid is None or cid == CHANNEL)
        )


class _RaisingServers:
    def has_permission(self, uid, sid, permission, cid=None):
        raise RuntimeError("permission store unavailable")


class _Dispatcher:
    def __init__(self):
        self.dispatched = []

    def on_event(self, event, user_ids):
        self.dispatched.append((event, list(user_ids)))


class _Harness(notif_event.EventMixin):
    def __init__(self, servers):
        self._servers = servers


def _frame(uid, *, server=SERVER, channel=CHANNEL):
    """Wire payload emitted by the creator for a channel-scoped mention."""
    return {
        "id": "1000",
        "type": "mention",
        "title": "You were mentioned",
        "content": PRIVATE_BODY,
        "content_preview": PRIVATE_BODY,
        "read": False,
        "created_at": 1,
        "link": f"/channels/{server}/{channel}/99",
        "sender_id": str(AUTHOR),
        # Authoritative scope stamped by the fixed creator. Pre-fix the
        # creator omits these, so the re-check has nothing to verify.
        "server_id": str(server) if server is not None else None,
        "channel_id": str(channel) if channel is not None else None,
    }


def _dispatch(monkeypatch, servers, uid, data, event_type=EventType.NOTIFICATION_CREATE):
    recorder = _Dispatcher()
    monkeypatch.setattr(ws_module, "is_setup", lambda: True)
    monkeypatch.setattr(ws_module, "get_dispatcher", lambda: recorder)
    harness = _Harness(servers)
    harness._dispatch_notification_event(uid, event_type, data)
    return recorder


def test_ws_notification_drops_recipient_who_lost_channel_view(monkeypatch):
    """A revoked viewer must not get the private body over their live socket."""
    recorder = _dispatch(
        monkeypatch, _Servers({ALLOWED}), DENIED, _frame(DENIED)
    )
    assert recorder.dispatched == [], (
        "a NOTIFICATION_CREATE carrying the private channel body was handed "
        "to the gateway for a recipient whose channels.view was revoked after "
        "the fan-out snapshot"
    )


def test_ws_notification_fails_closed_without_permission_authority(monkeypatch):
    """No channel permission source => no channel-scoped private frame."""
    recorder = _dispatch(monkeypatch, None, DENIED, _frame(DENIED))
    assert recorder.dispatched == []


def test_ws_notification_fails_closed_on_raising_permission_store(monkeypatch):
    """A raising permission store withholds the preview, never grants it."""
    recorder = _dispatch(
        monkeypatch, _RaisingServers(), DENIED, _frame(DENIED)
    )
    assert recorder.dispatched == []


def test_ws_notification_keeps_authorized_recipient(monkeypatch):
    """Positive control: a viewer who still has access gets their frame."""
    servers = _Servers({ALLOWED})
    recorder = _dispatch(monkeypatch, servers, ALLOWED, _frame(ALLOWED))
    assert len(recorder.dispatched) == 1
    event, users = recorder.dispatched[0]
    assert users == [ALLOWED]
    assert event.data["content_preview"] == PRIVATE_BODY
    assert (ALLOWED, SERVER, "channels.view", CHANNEL) in servers.checks


def test_ws_notification_keeps_dm_frame_without_channel_scope(monkeypatch):
    """DM notifications carry no channel to re-check; delivery is unchanged."""
    recorder = _dispatch(
        monkeypatch, None, ALLOWED, _frame(ALLOWED, server=None, channel=None)
    )
    assert len(recorder.dispatched) == 1
    assert recorder.dispatched[0][1] == [ALLOWED]


def test_ws_notification_read_badges_still_dispatch(monkeypatch):
    """Only private CREATE frames are re-checked; badge updates are unaffected."""
    data = {"id": "1000", "read": True}
    recorder = _dispatch(
        monkeypatch, None, DENIED, data, event_type=EventType.NOTIFICATION_UPDATE
    )
    assert len(recorder.dispatched) == 1
    assert recorder.dispatched[0][1] == [DENIED]
