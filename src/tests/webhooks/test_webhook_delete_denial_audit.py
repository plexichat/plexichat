"""A refused webhook deletion must reach the admin audit sink.

``WebhookCRUDMixin.delete_webhook`` used to reject a caller without
``webhooks.manage`` by raising ``PermissionDeniedError`` while leaving no
audit row. Deleting a webhook on a server you do not manage is a
security-relevant authorization boundary, so the refusal must be traceable in
``admin_audit_log``. This regression drives the manager directly and checks
for exactly one failed row carrying sanitized details.

Run with::

    pytest -n 0 -q src/tests/webhooks/test_webhook_delete_denial_audit.py
"""

import uuid

import pytest

import utils.config as config
from src.core.webhooks.exceptions import PermissionDeniedError


AUDIT_ACTION = "webhook.delete"


@pytest.fixture
def _db_admin_audit(monkeypatch):
    """Force the shared audit sink to write a queryable DB row (no file log)."""
    real_get = config.get

    def _get(key, default=None):
        if key == "admin_ui":
            return {"audit": {"log_to_database": True, "log_to_file": False}}
        return real_get(key, default)

    monkeypatch.setattr(config, "get", _get)


def _audit_rows(db, admin_id):
    return [
        dict(row)
        for row in db.fetch_all(
            "SELECT * FROM admin_audit_log WHERE admin_id = ? AND action = ?",
            (admin_id, AUDIT_ACTION),
        )
    ]


def _new_server_and_webhook(
    db, auth_manager, server_manager, webhook_manager, tag, owner
):
    server = server_manager.create_server(owner.id, f"wda_server_{tag}")
    channel = server_manager.get_channels(owner.id, server.id)[0]
    webhook = webhook_manager.create_webhook(
        user_id=owner.id, channel_id=channel.id, name=f"wda_hook_{tag}"
    )
    return webhook


def test_delete_denial_emits_failed_admin_audit(
    db, auth_manager, server_manager, webhook_manager, _db_admin_audit
):
    tag = uuid.uuid4().hex[:8]
    owner = auth_manager.register(
        username=f"wda_owner_{tag}",
        email=f"wda_owner_{tag}@example.com",
        password="TestPass123!",
    )
    attacker = auth_manager.register(
        username=f"wda_attacker_{tag}",
        email=f"wda_attacker_{tag}@example.com",
        password="TestPass123!",
    )
    webhook = _new_server_and_webhook(
        db, auth_manager, server_manager, webhook_manager, tag, owner
    )

    before = {row["id"] for row in _audit_rows(db, attacker.id)}
    with pytest.raises(PermissionDeniedError):
        webhook_manager.delete_webhook(attacker.id, webhook.id)

    new_rows = [row for row in _audit_rows(db, attacker.id) if row["id"] not in before]
    denied = [row for row in new_rows if row["status"] == "failed"]
    assert len(denied) == 1, (
        "a refused webhook deletion must emit exactly one failed admin audit "
        f"row, got {new_rows!r}"
    )
    row = denied[0]
    assert row["target_type"] == "webhook"
    assert int(row["target_id"]) == int(webhook.id)
    details = row["details"] or ""
    assert "not_allowed" in details

    # The audit sink stays sanitized: no webhook token, no permission payload.
    serialised = repr(new_rows)
    assert webhook.token not in serialised
    assert "permissions" not in serialised

    # The refusal fails closed: the victim's webhook still exists.
    assert (
        db.fetch_one("SELECT 1 FROM webhook_webhooks WHERE id = ?", (webhook.id,))
        is not None
    )


def test_owner_delete_still_succeeds(
    db, auth_manager, server_manager, webhook_manager, _db_admin_audit
):
    """Control: the legitimate owner path still deletes the webhook."""
    tag = uuid.uuid4().hex[:8]
    owner = auth_manager.register(
        username=f"wda_goodowner_{tag}",
        email=f"wda_goodowner_{tag}@example.com",
        password="TestPass123!",
    )
    webhook = _new_server_and_webhook(
        db, auth_manager, server_manager, webhook_manager, tag, owner
    )
    assert webhook_manager.delete_webhook(owner.id, webhook.id) is True
    assert (
        db.fetch_one("SELECT 1 FROM webhook_webhooks WHERE id = ?", (webhook.id,))
        is None
    )
