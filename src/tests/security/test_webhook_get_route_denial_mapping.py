"""``GET /webhooks/{id}`` must answer a refused caller with 403, not 500.

The route used to collapse every core-module error into a generic 500. A
caller who is authenticated but not allowed to manage the webhook therefore
got 500, while an id that does not exist got 404 -- so the status line doubled
as a cross-tenant existence oracle, and an authorization refusal was reported
as a server fault. The sibling ``PATCH``/``DELETE``/``regenerate-token``
handlers already map typed webhook errors to 403/404; the read handler must
agree with them.
"""

import uuid


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _second_user(auth_manager):
    """Register and log in a fresh, real user (not the server owner)."""
    unique = uuid.uuid4().hex[:8]
    user = auth_manager.register(
        username=f"webhook_probe_{unique}",
        email=f"webhook_probe_{unique}@test.local",
        password="TestPass123!",
    )
    return user, auth_manager.login(user.username, "TestPass123!").token


def _make_webhook(modules, server) -> object:
    """Create a webhook in a fresh text channel of the server as its owner."""
    channel = modules.servers.create_channel(
        server.owner_id,
        server.id,
        f"webhook-{uuid.uuid4().hex[:6]}",
        channel_type=modules.servers.ChannelType.TEXT,
    )
    return modules.webhooks.create_webhook(
        user_id=server.owner_id,
        channel_id=channel.id,
        name=f"probe-{uuid.uuid4().hex[:6]}",
    )


def test_foreign_user_gets_403_not_500(
    test_client, modules, test_server, auth_manager
) -> None:
    server, _owner = test_server
    webhook = _make_webhook(modules, server)
    _other, token = _second_user(auth_manager)

    response = test_client.get(
        f"/api/v1/webhooks/{webhook.id}", headers=_headers(token)
    )

    assert response.status_code == 403, response.text
    assert response.json()["error"]["code"] == 403


def test_member_without_manage_gets_403(
    test_client, modules, test_server, auth_manager
) -> None:
    server, _owner = test_server
    other, token = _second_user(auth_manager)
    modules.servers.add_member(server.id, other.id)
    webhook = _make_webhook(modules, server)

    response = test_client.get(
        f"/api/v1/webhooks/{webhook.id}", headers=_headers(token)
    )

    assert response.status_code == 403, response.text


def test_missing_webhook_stays_404(test_client, test_user_with_token) -> None:
    response = test_client.get(
        "/api/v1/webhooks/987654321012345678",
        headers=_headers(test_user_with_token["token"]),
    )

    assert response.status_code == 404, response.text


def test_owner_can_still_read(
    test_client, modules, test_server, test_user_with_token
) -> None:
    server, _owner = test_server
    webhook = _make_webhook(modules, server)

    response = test_client.get(
        f"/api/v1/webhooks/{webhook.id}",
        headers=_headers(test_user_with_token["token"]),
    )

    assert response.status_code == 200, response.text
    assert response.json()["id"] == str(webhook.id)
