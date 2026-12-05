"""Regression: the cross-conversation scheduled-messages LIST re-authorizes
every channel-backed row against the caller's LIVE channel view before
serializing its plaintext content and attachment metadata.

``GET /scheduled-messages`` is authorized by the caller's user token and its
query is owner-scoped, but each row carries the plaintext scheduled body for a
target conversation. A user denied ``channels.view`` on the backing server
channel (kick, role revoke, channel override after scheduling) still received
that channel's content from the list. The create-time
``_assert_channel_post_access`` check is a snapshot and does not protect this
read-time serialization boundary. Fail closed when no permission authority is
available. Genuine DM/group rows have no backing channel and are unchanged.
"""

import asyncio
from types import SimpleNamespace

import pytest

import src.api.routes.features.scheduled_messages as sched_route

pytestmark = pytest.mark.unit

PRIVATE_BODY = "private-channel-scheduled-body-marker-sec-zb147"
ALLOWED_BODY = "allowed-channel-scheduled-body-marker-sec-zb147"
DM_BODY = "dm-scheduled-body-marker-sec-zb147"
SERVER = 14700
ALLOWED_CHANNEL = 147
DENIED_CHANNEL = 148
ALLOWED_CONV = 1471
DENIED_CONV = 1472
DM_CONV = 1473
USER = 3147

_CONV_MAP = {
    ALLOWED_CONV: {"id": ALLOWED_CHANNEL, "server_id": SERVER},
    DENIED_CONV: {"id": DENIED_CHANNEL, "server_id": SERVER},
}


class _Servers:
    """Authority whose verdict can change after a message is scheduled."""

    def __init__(self, allowed):
        self.allowed = set(allowed)

    def get_channel_by_conversation(self, conv):
        return _CONV_MAP.get(int(conv))

    def has_permission(self, uid, sid, permission, cid=None):
        return (
            uid == USER
            and sid == SERVER
            and permission == "channels.view"
            and cid in self.allowed
        )


def _row(nid, conv, body):
    return {
        "id": nid,
        "conversation_id": conv,
        "author_id": USER,
        "content": body,
        "scheduled_at": 1,
        "status": "pending",
        "attachments": None,
    }


def _call_route(rows, servers, monkeypatch):
    monkeypatch.setattr(sched_route.api, "get_db", lambda: object())
    monkeypatch.setattr(sched_route.api, "get_servers", lambda: servers)
    monkeypatch.setattr(
        sched_route.ScheduledMessageService,
        "list_scheduled_messages",
        lambda self, *a, **k: [dict(r) for r in rows],
    )
    return asyncio.run(
        sched_route.list_scheduled_messages(
            conversation_id=None,
            status=None,
            limit=50,
            current_user=SimpleNamespace(user_id=USER, token_type="user"),
        )
    )


def _bodies(response):
    return [row["content"] for row in response["scheduled_messages"]]


def test_scheduled_list_drops_channel_denied_viewer(monkeypatch):
    """A user denied channels.view must not get that channel's content."""
    response = _call_route(
        [
            _row(1, ALLOWED_CONV, ALLOWED_BODY),
            _row(2, DENIED_CONV, PRIVATE_BODY),
        ],
        _Servers({ALLOWED_CHANNEL}),
        monkeypatch,
    )
    bodies = _bodies(response)
    assert PRIVATE_BODY not in bodies, (
        "scheduled-message list leaked a private-channel plaintext body to a "
        "user whose channels.view was revoked after scheduling"
    )
    assert ALLOWED_BODY in bodies


def test_scheduled_list_fails_closed_without_permission_authority(monkeypatch):
    """No permission authority => no channel-backed scheduled row."""
    response = _call_route(
        [_row(2, DENIED_CONV, PRIVATE_BODY)],
        None,
        monkeypatch,
    )
    assert PRIVATE_BODY not in _bodies(response)
    assert response["scheduled_messages"] == []


def test_scheduled_list_keeps_dm_rows_without_channel_scope(monkeypatch):
    """DM/group rows have no backing channel; serialization is unchanged."""
    response = _call_route(
        [_row(3, DM_CONV, DM_BODY)],
        _Servers(set()),
        monkeypatch,
    )
    assert DM_BODY in _bodies(response)
