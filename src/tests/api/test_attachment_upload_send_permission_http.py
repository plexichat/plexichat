"""HTTP contract: uploading an attachment to a channel needs ``messages.send``.

``_require_attachment_send_access`` (the conversation-alias gate) is pinned by
its own unit tests, but the *direct* channel branch of
``POST /api/v1/channels/{channel_id}/attachments`` -- the one that runs when the
URL is a real ``srv_channels`` id -- had no HTTP-level coverage. A member who
can see a channel but was denied ``messages.send`` (a channel override here)
must be refused with 403 before any bytes are stored, while a member with the
grant still uploads.
"""

from __future__ import annotations

import pytest

pytestmark = [pytest.mark.api]


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _upload(client, token: str, channel_id: int, name: str = "probe.txt"):
    return client.post(
        f"/api/v1/channels/{channel_id}/attachments",
        headers=_headers(token),
        files={"file": (name, b"attachment probe body", "text/plain")},
    )


@pytest.fixture
def channel(modules, test_server):
    server, _owner = test_server
    return server, modules.servers.get_channels(server.owner_id, server.id)[0]


def test_member_denied_messages_send_cannot_upload(
    test_client, modules, test_server, test_user_with_token, second_test_user, channel
):
    server, channel_obj = channel
    owner = test_user_with_token["user"]
    member = second_test_user["user"]
    modules.servers.add_member(server.id, member.id)
    # The @everyone defaults grant messages.send, so deny it explicitly for
    # this member on this channel. channels.view stays granted.
    modules.servers.set_channel_override(
        owner.id,
        channel_obj.id,
        "member",
        member.id,
        allow={"channels.view": True},
        deny={"messages.send": True},
    )

    denied = _upload(
        test_client, second_test_user["token"], channel_obj.id, "denied.txt"
    )
    assert denied.status_code == 403, denied.text
    assert denied.json() == {
        "error": {
            "code": 403,
            "message": "You do not have permission to upload files in this channel",
        }
    }

    # Control: the same endpoint stores the file for a member who may send.
    allowed = _upload(
        test_client, test_user_with_token["token"], channel_obj.id, "allowed.txt"
    )
    assert allowed.status_code == 200, allowed.text
    assert allowed.json()["id"]


def test_non_member_gets_a_403_for_an_existing_channel(
    test_client, modules, test_server, second_test_user, channel
):
    server, channel_obj = channel

    denied = _upload(
        test_client, second_test_user["token"], channel_obj.id, "outsider.txt"
    )

    # Authenticated but not a member: the channel exists, so this is a denial,
    # never a 404 existence oracle.
    assert denied.status_code == 403, denied.text
    assert denied.json()["error"]["code"] == 403
