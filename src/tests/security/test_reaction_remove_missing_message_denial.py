"""``DELETE .../reactions/{emoji}`` must answer a missing message with 404.

``_validate_message_in_channel`` raises ``HTTPException(404)`` when the
message id does not belong to the channel (or does not exist), but the
handler's inner broad ``except Exception`` swallowed it and rewrote it as a
generic 500. A foreign *existing* message is refused earlier by the
channel-view gate with 403, so the 403-vs-500 pair doubled as a message-id
existence oracle and reported an authorization/not-found refusal as a server
fault.
"""

import uuid


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _second_user(auth_manager):
    """Register and log in a fresh user (the server owner is the victim)."""
    unique = uuid.uuid4().hex[:8]
    user = auth_manager.register(
        username=f"reaction_probe_{unique}",
        email=f"reaction_probe_{unique}@test.local",
        password="TestPass123!",
    )
    return user, auth_manager.login(user.username, "TestPass123!").token


def _owner_channel(modules, owner):
    server = modules.servers.create_server(
        owner.id, f"reaction-probe-{uuid.uuid4().hex[:6]}"
    )
    channel = modules.servers.create_channel(
        owner.id,
        server.id,
        "general",
        channel_type=modules.servers.ChannelType.TEXT,
    )
    return server, channel


def test_missing_message_is_404_not_500(
    test_client, modules, auth_manager, test_user_with_token
) -> None:
    owner = test_user_with_token["user"]
    _server, channel = _owner_channel(modules, owner)
    _other, token = _second_user(auth_manager)
    missing_message_id = "987654321012345678"

    response = test_client.delete(
        f"/api/v1/channels/{channel.id}/messages/{missing_message_id}/reactions/probe",
        headers=_headers(token),
    )

    assert response.status_code == 404, response.text
    assert response.json()["error"]["code"] == 404


def test_foreign_existing_message_stays_403(
    test_client, modules, auth_manager, test_user_with_token
) -> None:
    owner = test_user_with_token["user"]
    _server, channel = _owner_channel(modules, owner)
    message = modules.messaging.send_message(
        owner.id, channel.conversation_id, "owner-private-content"
    )
    _other, token = _second_user(auth_manager)

    response = test_client.delete(
        f"/api/v1/channels/{channel.id}/messages/{message.id}/reactions/probe",
        headers=_headers(token),
    )

    assert response.status_code == 403, response.text


def test_owner_missing_reaction_is_idempotent(
    test_client, modules, test_user_with_token
) -> None:
    owner = test_user_with_token["user"]
    _server, channel = _owner_channel(modules, owner)
    message = modules.messaging.send_message(
        owner.id, channel.conversation_id, "owner-message"
    )

    response = test_client.delete(
        f"/api/v1/channels/{channel.id}/messages/{message.id}/reactions/👍",
        headers=_headers(test_user_with_token["token"]),
    )

    assert response.status_code in (200, 404), response.text
