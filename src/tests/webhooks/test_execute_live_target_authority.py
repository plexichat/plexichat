"""Inbound webhook execution must re-check its delivery target's live authority.

The async delivery path (``filter_authorized_deliveries``) drops queued
deliveries when the webhook's channel/server is tombstoned or the creator is
no longer a server member. The synchronous ``POST /webhooks/{id}/{token}``
path lacked the same re-check: channel deletion only tombstones
``srv_channels`` (it does not cascade to webhook rows), so a token holder
kept posting into a channel its creator could no longer access.

These tests wire a spy messaging module so a delivery attempt is observable
without touching the network or depending on participant-cache state.
"""

import uuid

import pytest

from src.core.webhooks.exceptions import InvalidWebhookContentError
from src.core.webhooks.manager import WebhookManager


class _SpyMessaging:
    """Minimal messaging double: records send attempts, posts nothing."""

    def __init__(self):
        self.calls = []

    def send_message(self, **kwargs):
        self.calls.append(kwargs)

        class _Message:
            id = 987654321

        return _Message()


def _make(db, auth_manager, server_manager, with_other_member=False):
    spy = _SpyMessaging()
    manager = WebhookManager(
        db,
        auth_module=auth_manager,
        messaging_module=spy,
        servers_module=server_manager,
    )
    uid = uuid.uuid4().hex[:8]
    owner = auth_manager.register(
        username=f"target_owner_{uid}",
        email=f"target_owner_{uid}@example.com",
        password="TestPass123!",
    )
    server = server_manager.create_server(owner.id, f"Target Test {uid}")
    if with_other_member:
        other = auth_manager.register(
            username=f"target_other_{uid}",
            email=f"target_other_{uid}@example.com",
            password="TestPass123!",
        )
        server_manager.add_member(server.id, other.id)
    channel = server_manager.get_channels(owner.id, server.id)[0]
    webhook = manager.create_webhook(
        user_id=owner.id, channel_id=channel.id, name=f"target-{uid}"
    )
    return manager, spy, webhook, owner, server, channel


def test_live_execute_delivers_to_active_target(
    db, auth_manager, server_manager
):
    """Control: an untouched target still delivers through the webhook."""
    manager, spy, webhook, _owner, _server, _channel = _make(
        db, auth_manager, server_manager
    )
    result = manager.execute_webhook(
        webhook_id=webhook.id, token=webhook.token, content="ok", wait=True
    )
    assert result is not None
    assert len(spy.calls) == 1


def test_execute_rejects_soft_deleted_channel(db, auth_manager, server_manager):
    """A tombstoned delivery channel must not receive a webhook message."""
    manager, spy, webhook, _owner, _server, channel = _make(
        db, auth_manager, server_manager
    )
    db.execute(
        "UPDATE srv_channels SET deleted = 1, deleted_at = ? WHERE id = ?",
        (1, channel.id),
    )
    with pytest.raises(InvalidWebhookContentError):
        manager.execute_webhook(
            webhook_id=webhook.id, token=webhook.token, content="denied", wait=True
        )
    assert spy.calls == [], "no message may be sent to a deleted channel"


def test_execute_rejects_soft_deleted_server(db, auth_manager, server_manager):
    """A tombstoned server must not receive a webhook message."""
    manager, spy, webhook, _owner, server, _channel = _make(
        db, auth_manager, server_manager
    )
    db.execute(
        "UPDATE srv_servers SET deleted = 1, deleted_at = ? WHERE id = ?",
        (1, server.id),
    )
    with pytest.raises(InvalidWebhookContentError):
        manager.execute_webhook(
            webhook_id=webhook.id, token=webhook.token, content="denied", wait=True
        )
    assert spy.calls == [], "no message may be sent into a deleted server"


def test_execute_rejects_removed_server_member(db, auth_manager, server_manager):
    """A creator stripped of server membership must not keep webhook access."""
    manager, spy, webhook, owner, server, _channel = _make(
        db, auth_manager, server_manager, with_other_member=True
    )
    member_row = db.fetch_one(
        "SELECT id FROM srv_members WHERE server_id = ? AND user_id = ?",
        (server.id, owner.id),
    )
    assert member_row is not None
    # srv_member_roles has an FK to srv_members.id; mirror
    # ServerManager.remove_member's cascade cleanup before removing the row.
    db.execute(
        "DELETE FROM srv_member_roles WHERE member_id = ?", (member_row["id"],)
    )
    db.execute(
        "DELETE FROM srv_members WHERE server_id = ? AND user_id = ?",
        (server.id, owner.id),
    )
    with pytest.raises(InvalidWebhookContentError):
        manager.execute_webhook(
            webhook_id=webhook.id, token=webhook.token, content="denied", wait=True
        )
    assert spy.calls == [], "a removed creator may not post through the webhook"
