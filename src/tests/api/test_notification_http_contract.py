"""Two-user HTTP contract for the ``/users/@me`` notification routes.

One user drives real mutations -- server-channel mentions, DM mentions and
replies -- while the other user's inbox, unread badges, read state and
preferences are asserted through the real FastAPI app. Gateway frames emitted
on creation and on read are captured at the dispatcher boundary, so their
payload shape is pinned next to the HTTP responses.

The HTTP list exposes only ``limit`` and ``unread_only`` (no mention / channel
/ cursor query parameters); the manager-level filters stay covered by
``src/tests/notifications/test_notification_feed.py``.

Every assertion is owner-scoped on purpose: a notification id is a bearer
capability, so a foreign id must behave exactly like a missing one and must
never be readable or mutable by another user.
"""

import uuid
from unittest.mock import patch

import pytest

from src.core.events.types import EventType
from src.core.notifications.models import NotificationLevel
from src.utils import encryption

pytestmark = pytest.mark.api

LIST_PATH = "/api/v1/users/@me/notifications"


class _CaptureGateway:
    """Dispatcher stand-in that records exactly what the gateway would send."""

    def __init__(self):
        self.events = []

    def on_event(self, event, user_ids):
        self.events.append((event.event_type, event.data, list(user_ids)))

    def frames(self, event_type):
        return [
            (data, user_ids)
            for captured_type, data, user_ids in self.events
            if captured_type == event_type
        ]


@pytest.fixture(autouse=True)
def _sync_notification_dispatch(monkeypatch):
    """Run the send-path fan-out inline so assertions are deterministic."""
    monkeypatch.setenv("PLEXICHAT_SYNC_NOTIFICATION_DISPATCH", "1")


@pytest.fixture
def gateway(monkeypatch):
    """Capture the frames the notification fan-out hands to the gateway."""
    import src.api.websocket as ws

    capture = _CaptureGateway()
    monkeypatch.setattr(ws, "is_setup", lambda: True)
    monkeypatch.setattr(ws, "get_dispatcher", lambda: capture)
    return capture


@pytest.fixture
def server_channel(modules, test_user_with_token, second_test_user):
    """A server channel both API users can view."""
    owner = test_user_with_token["user"]
    member = second_test_user["user"]
    server = modules.servers.create_server(
        owner.id, f"Notif HTTP {uuid.uuid4().hex[:8]}"
    )
    channel = modules.servers.create_channel(
        user_id=owner.id,
        server_id=server.id,
        name="general",
        channel_type=modules.servers.ChannelType.TEXT,
    )
    modules.servers.add_member(server.id, member.id)
    conversation_id = modules.servers.get_channel_conversation_id(channel.id)
    return server, channel, conversation_id


@pytest.fixture
def dm(modules, test_user_with_token, second_test_user):
    return modules.messaging.create_dm(
        test_user_with_token["user"].id, second_test_user["user"].id
    )


def _headers(token):
    return {"Authorization": f"Bearer {token}"}


def _list(client, token, **params):
    return client.get(LIST_PATH, headers=_headers(token), params=params)


def _ids(response):
    return {n["id"] for n in response.json()["notifications"]}


def _mark_read(client, token, notification_id):
    return client.put(f"{LIST_PATH}/{notification_id}/read", headers=_headers(token))


def _mark_all_read(client, token):
    return client.put(f"{LIST_PATH}/read-all", headers=_headers(token))


def _delete(client, token, notification_id):
    return client.delete(f"{LIST_PATH}/{notification_id}", headers=_headers(token))


def _register_user(modules, name):
    unique = uuid.uuid4().hex[:8]
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return modules.auth.register(
            username=f"{name}_{unique}",
            email=f"{name}_{unique}@example.com",
            password="TestPass123!",
        )


def _login_token(modules, user):
    """Log in a freshly registered user and return its bearer token."""
    with patch.object(encryption, "verify_password", return_value=True):
        return modules.auth.login(user.username, "TestPass123!").token


# ---------------------------------------------------------------------------
# Creation from real mutations
# ---------------------------------------------------------------------------


def test_channel_mention_creates_one_notification_and_gateway_frame(
    test_client,
    test_user_with_token,
    second_test_user,
    modules,
    server_channel,
    gateway,
):
    owner = test_user_with_token["user"]
    member = second_test_user["user"]
    server, channel, conversation_id = server_channel

    message = modules.messaging.send_message(
        owner.id, conversation_id, f"<@{member.id}> ping"
    )

    response = _list(test_client, second_test_user["token"])
    assert response.status_code == 200
    body = response.json()
    assert len(body["notifications"]) == 1
    notification = body["notifications"][0]
    assert notification["read"] is False
    assert notification["type"] == "mention"
    assert notification["title"] == "You were mentioned"
    assert notification["content_preview"] == f"<@{member.id}> ping"
    assert notification["sender_id"] == str(owner.id)
    assert notification["link"] == f"/channels/{server.id}/{channel.id}/{message.id}"
    assert body["unread_count"] == 1
    assert body["total_unread"] == 1

    # The author's own inbox is untouched by their mention.
    owner_body = _list(test_client, test_user_with_token["token"]).json()
    assert owner_body["notifications"] == []
    assert owner_body["unread_count"] == 0
    assert owner_body["total_unread"] == 0

    frames = gateway.frames(EventType.NOTIFICATION_CREATE)
    assert len(frames) == 1
    data, recipients = frames[0]
    assert recipients == [member.id]
    assert data == {
        "id": notification["id"],
        "type": "mention",
        "title": "You were mentioned",
        "content": f"<@{member.id}> ping",
        "content_preview": f"<@{member.id}> ping",
        "read": False,
        "created_at": notification["created_at"],
        "link": notification["link"],
        "sender_id": str(owner.id),
        "server_id": str(server.id),
        "channel_id": str(channel.id),
    }


def test_dm_mention_notifies_only_the_other_participant(
    test_client,
    test_user_with_token,
    second_test_user,
    modules,
    dm,
    gateway,
):
    owner = test_user_with_token["user"]
    member = second_test_user["user"]

    message = modules.messaging.send_message(owner.id, dm.id, f"<@{member.id}> dm")

    body = _list(test_client, second_test_user["token"]).json()
    assert len(body["notifications"]) == 1
    notification = body["notifications"][0]
    assert notification["link"] == f"/channels/@me/{dm.id}/{message.id}"
    assert notification["read"] is False
    assert body["total_unread"] == 1

    assert (
        _list(test_client, test_user_with_token["token"]).json()["notifications"] == []
    )

    frames = gateway.frames(EventType.NOTIFICATION_CREATE)
    assert len(frames) == 1
    data, recipients = frames[0]
    assert recipients == [member.id]
    # DMs carry no channel scope for the delivery-time live re-check.
    assert data["server_id"] is None
    assert data["channel_id"] is None


def test_reply_with_mention_creates_notification(
    test_client, test_user_with_token, second_test_user, modules, dm
):
    owner = test_user_with_token["user"]
    member = second_test_user["user"]
    original = modules.messaging.send_message(owner.id, dm.id, "original")

    reply = modules.messaging.send_message(
        member.id,
        dm.id,
        f"<@{owner.id}> replying",
        reply_to_id=original.id,
    )

    body = _list(test_client, test_user_with_token["token"]).json()
    assert len(body["notifications"]) == 1
    assert body["notifications"][0]["link"] == f"/channels/@me/{dm.id}/{reply.id}"
    assert body["total_unread"] == 1


def test_plain_message_without_mention_creates_no_notification(
    test_client, test_user_with_token, second_test_user, modules, dm
):
    owner = test_user_with_token["user"]

    modules.messaging.send_message(owner.id, dm.id, "no mention here")

    body = _list(test_client, second_test_user["token"]).json()
    assert body == {"notifications": [], "unread_count": 0, "total_unread": 0}


# ---------------------------------------------------------------------------
# Listing, filters and unread counts
# ---------------------------------------------------------------------------


def test_list_filters_and_counts_match_and_are_page_independent(
    test_client, test_user_with_token, second_test_user, modules, dm
):
    owner = test_user_with_token["user"]
    member = second_test_user["user"]
    for index in range(2):
        modules.messaging.send_message(
            owner.id, dm.id, f"<@{member.id}> message {index}"
        )

    before = _list(test_client, second_test_user["token"]).json()
    assert len(before["notifications"]) == 2
    assert before["unread_count"] == 2
    assert before["total_unread"] == 2
    assert all(n["read"] is False for n in before["notifications"])

    read_id = before["notifications"][0]["id"]
    assert (
        _mark_read(test_client, second_test_user["token"], read_id).status_code == 200
    )

    after = _list(test_client, second_test_user["token"]).json()
    assert len(after["notifications"]) == 2
    assert after["unread_count"] == 1
    assert after["total_unread"] == 1

    unread = _list(test_client, second_test_user["token"], unread_only=True).json()
    assert read_id not in {n["id"] for n in unread["notifications"]}
    assert len(unread["notifications"]) == 1
    assert unread["total_unread"] == 1

    # A truncated page keeps the user-scoped totals intact.
    page = _list(test_client, second_test_user["token"], limit=1).json()
    assert len(page["notifications"]) == 1
    assert page["total_unread"] == 1


# ---------------------------------------------------------------------------
# Mark read: idempotent, owner-scoped, gateway-synced
# ---------------------------------------------------------------------------


def test_mark_one_read_is_idempotent_and_syncs_once(
    test_client, test_user_with_token, second_test_user, modules, dm, gateway
):
    owner = test_user_with_token["user"]
    member = second_test_user["user"]
    modules.messaging.send_message(owner.id, dm.id, f"<@{member.id}> once")
    notification_id = _list(test_client, second_test_user["token"]).json()[
        "notifications"
    ][0]["id"]

    first = _mark_read(test_client, second_test_user["token"], notification_id)
    assert first.status_code == 200
    assert first.json() == {"success": True, "message": None}
    assert gateway.frames(EventType.NOTIFICATION_UPDATE) == [
        ({"id": notification_id, "read": True}, [member.id])
    ]

    second = _mark_read(test_client, second_test_user["token"], notification_id)
    assert second.status_code == 200
    assert second.json() == {"success": True, "message": None}
    assert len(gateway.frames(EventType.NOTIFICATION_UPDATE)) == 1
    assert _list(test_client, second_test_user["token"]).json()["total_unread"] == 0


def test_mark_all_read_is_idempotent_and_syncs_all_read(
    test_client, test_user_with_token, second_test_user, modules, dm, gateway
):
    owner = test_user_with_token["user"]
    member = second_test_user["user"]
    for index in range(2):
        modules.messaging.send_message(owner.id, dm.id, f"<@{member.id}> bulk {index}")

    first = _mark_all_read(test_client, second_test_user["token"])
    assert first.status_code == 200
    assert first.json() == {"success": True, "message": None}
    assert gateway.frames(EventType.NOTIFICATION_UPDATE) == [
        ({"all_read": True}, [member.id])
    ]

    body = _list(test_client, second_test_user["token"]).json()
    assert all(n["read"] is True for n in body["notifications"])
    assert body["unread_count"] == 0
    assert body["total_unread"] == 0

    second = _mark_all_read(test_client, second_test_user["token"])
    assert second.status_code == 200
    assert (
        _list(test_client, second_test_user["token"], unread_only=True).json()[
            "notifications"
        ]
        == []
    )


# ---------------------------------------------------------------------------
# Cross-user isolation: read and mutate
# ---------------------------------------------------------------------------


def test_foreign_notification_ids_are_existence_blind_and_never_mutated(
    test_client, test_user_with_token, second_test_user, modules, dm
):
    owner = test_user_with_token["user"]
    member = second_test_user["user"]
    modules.messaging.send_message(owner.id, dm.id, f"<@{member.id}> private")
    notification_id = _list(test_client, second_test_user["token"]).json()[
        "notifications"
    ][0]["id"]
    nonexistent = "999999999999999999"

    # A foreign id and an id that never existed are indistinguishable.
    for operation in (_mark_read, _delete):
        foreign = operation(test_client, test_user_with_token["token"], notification_id)
        missing = operation(test_client, test_user_with_token["token"], nonexistent)
        assert foreign.status_code == 404, foreign.text
        assert missing.status_code == 404, missing.text
        assert foreign.json() == missing.json()

    # read-all is owner-scoped: it cannot ack another user's rows.
    assert _mark_all_read(test_client, test_user_with_token["token"]).status_code == 200
    member_body = _list(test_client, second_test_user["token"]).json()
    assert len(member_body["notifications"]) == 1
    assert member_body["notifications"][0]["id"] == notification_id
    assert member_body["notifications"][0]["read"] is False
    assert member_body["total_unread"] == 1
    assert notification_id not in _ids(
        _list(test_client, test_user_with_token["token"])
    )


def test_delete_own_notification_removes_row_and_badge(
    test_client, test_user_with_token, second_test_user, modules, dm
):
    owner = test_user_with_token["user"]
    member = second_test_user["user"]
    modules.messaging.send_message(owner.id, dm.id, f"<@{member.id}> delete me")
    notification_id = _list(test_client, second_test_user["token"]).json()[
        "notifications"
    ][0]["id"]

    deleted = _delete(test_client, second_test_user["token"], notification_id)
    assert deleted.status_code == 200
    assert deleted.json() == {"success": True, "message": None}

    body = _list(test_client, second_test_user["token"]).json()
    assert body["notifications"] == []
    assert body["unread_count"] == 0
    assert body["total_unread"] == 0

    again = _delete(test_client, second_test_user["token"], notification_id)
    assert again.status_code == 404


def test_malformed_notification_ids_are_400(test_client, second_test_user):
    for operation in (_mark_read, _delete):
        for bad in ("not-a-number", "-1", "0", "1_2", "9" * 33):
            response = operation(test_client, second_test_user["token"], bad)
            assert response.status_code == 400, (operation.__name__, bad, response.text)


def test_unauthenticated_notification_routes_are_401(test_client):
    assert test_client.get(LIST_PATH).status_code == 401
    assert test_client.put(f"{LIST_PATH}/1/read").status_code == 401
    assert test_client.put(f"{LIST_PATH}/read-all").status_code == 401
    assert test_client.delete(f"{LIST_PATH}/1").status_code == 401


# ---------------------------------------------------------------------------
# Preferences: suppression only for the opted-out user
# ---------------------------------------------------------------------------


def test_server_mute_suppresses_channel_mention_but_not_dm(
    test_client, test_user_with_token, second_test_user, modules, server_channel
):
    from src.core import notifications as notifications_module

    owner = test_user_with_token["user"]
    member = second_test_user["user"]
    server, _channel, conversation_id = server_channel
    control = _register_user(modules, "control")
    modules.servers.add_member(server.id, control.id)

    notifications_module.update_notification_settings(
        member.id, server_id=server.id, level=NotificationLevel.MUTED
    )

    modules.messaging.send_message(
        owner.id, conversation_id, f"<@{member.id}> <@{control.id}> scoped"
    )
    assert _list(test_client, second_test_user["token"]).json()["notifications"] == []
    control_body = _list(test_client, _login_token(modules, control)).json()
    assert len(control_body["notifications"]) == 1, "control proves the fan-out ran"

    # The mute is server-scoped: the same user still gets DM mentions.
    dm = modules.messaging.create_dm(owner.id, member.id)
    modules.messaging.send_message(owner.id, dm.id, f"<@{member.id}> dm escapes")
    assert (
        len(_list(test_client, second_test_user["token"]).json()["notifications"]) == 1
    )


def test_global_mute_suppresses_every_mention_for_that_user_only(
    test_client, test_user_with_token, second_test_user, modules
):
    from src.core import notifications as notifications_module

    owner = test_user_with_token["user"]
    member = second_test_user["user"]
    control = _register_user(modules, "control")
    group = modules.messaging.create_group(
        owner.id, "mute group", [member.id, control.id]
    )

    notifications_module.update_notification_settings(
        member.id, level=NotificationLevel.MUTED
    )

    modules.messaging.send_message(
        owner.id, group.id, f"<@{member.id}> <@{control.id}> everyone"
    )
    assert _list(test_client, second_test_user["token"]).json()["notifications"] == []
    control_body = _list(test_client, _login_token(modules, control)).json()
    assert len(control_body["notifications"]) == 1


def test_dm_notifications_preference_suppresses_dm_mentions_only(
    test_client, test_user_with_token, second_test_user, modules, dm, server_channel
):
    from src.core import notifications as notifications_module

    owner = test_user_with_token["user"]
    member = second_test_user["user"]
    _server, _channel, conversation_id = server_channel
    notifications_module.update_notification_settings(member.id, dm_notifications=False)

    modules.messaging.send_message(owner.id, dm.id, f"<@{member.id}> dm off")
    assert _list(test_client, second_test_user["token"]).json()["notifications"] == []

    modules.messaging.send_message(
        owner.id, conversation_id, f"<@{member.id}> server still on"
    )
    assert (
        len(_list(test_client, second_test_user["token"]).json()["notifications"]) == 1
    )


def test_channel_mute_http_is_per_user_and_mentions_still_deliver(
    test_client, test_user_with_token, second_test_user, modules, server_channel
):
    owner = test_user_with_token["user"]
    member = second_test_user["user"]
    server, channel, conversation_id = server_channel
    mute_path = f"/api/v1/users/@me/notification-settings/channels/{channel.id}/mute"

    muted = test_client.put(
        mute_path,
        headers=_headers(second_test_user["token"]),
        json={"muted": True, "duration_minutes": 0},
    )
    assert muted.status_code == 200
    assert muted.json() == {
        "channel_id": str(channel.id),
        "muted": True,
        "muted_until": None,
        "level": "muted",
    }

    # The override belongs to the caller only.
    assert (
        test_client.get(mute_path, headers=_headers(second_test_user["token"])).json()[
            "muted"
        ]
        is True
    )
    assert (
        test_client.get(
            mute_path, headers=_headers(test_user_with_token["token"])
        ).json()["muted"]
        is False
    )

    # A muted channel still counts genuine mentions (documented semantics).
    modules.messaging.send_message(
        owner.id, conversation_id, f"<@{member.id}> muted but mentioned"
    )
    assert (
        len(_list(test_client, second_test_user["token"]).json()["notifications"]) == 1
    )

    unmuted = test_client.put(
        mute_path,
        headers=_headers(second_test_user["token"]),
        json={"muted": False},
    )
    assert unmuted.status_code == 200
    assert unmuted.json()["muted"] is False
    assert unmuted.json()["level"] == "all"
