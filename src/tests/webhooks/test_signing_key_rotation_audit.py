"""A successful webhook signing-key rotation must reach the admin audit sink.

``WebhookManager.rotate_signing_key`` retires a live signing credential and
mints a new keypair, but it only wrote ``logger.info``: the successful
mutation left no queryable ``admin_audit_log`` row, while a refused webhook
update/delete is already recorded. Key rotation is a credential-minting
action, so the actor, target and a fixed detail must be traceable.

The audit row must never carry key material: no public key, no encrypted
private key, no signature and no webhook token.

Run with::

    pytest -n 0 -q src/tests/webhooks/test_signing_key_rotation_audit.py
"""

import base64
import uuid

import pytest

import utils.config as config

pytestmark = [pytest.mark.webhooks, pytest.mark.security]

AUDIT_ACTION = "webhook.signing_key.rotate"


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


def test_rotation_emits_one_success_audit_row(
    db, auth_manager, server_manager, webhook_manager, _db_admin_audit
):
    tag = uuid.uuid4().hex[:8]
    owner = auth_manager.register(
        username=f"ska_owner_{tag}",
        email=f"ska_owner_{tag}@example.com",
        password="TestPass123!",
    )
    server = server_manager.create_server(owner.id, f"ska_server_{tag}")
    channel = server_manager.get_channels(owner.id, server.id)[0]
    webhook = webhook_manager.create_webhook(
        user_id=owner.id, channel_id=channel.id, name=f"ska_hook_{tag}"
    )

    before = {row["id"] for row in _audit_rows(db, owner.id)}
    new_public_key = webhook_manager.rotate_signing_key(webhook.id, owner.id)

    new_rows = [row for row in _audit_rows(db, owner.id) if row["id"] not in before]
    assert len(new_rows) == 1, (
        "a successful signing-key rotation must emit exactly one admin audit "
        f"row, got {new_rows!r}"
    )
    row = new_rows[0]
    assert row["status"] == "success"
    assert row["target_type"] == "webhook"
    assert int(row["target_id"]) == int(webhook.id)
    details = row["details"] or ""
    assert "signing_key" in details

    # The sink stays sanitized: no public key, private-key ciphertext,
    # signature material or webhook token in the audit row.
    stored = db.fetch_one(
        "SELECT signing_key_private_encrypted FROM webhook_webhooks WHERE id = ?",
        (webhook.id,),
    )
    serialised = repr(new_rows)
    assert base64.b64encode(bytes(new_public_key)).decode("ascii") not in serialised
    assert webhook.token not in serialised
    private_encrypted = dict(stored).get("signing_key_private_encrypted")
    if private_encrypted:
        assert str(private_encrypted) not in serialised


def test_refused_rotation_emits_no_success_audit_row(
    db, auth_manager, server_manager, webhook_manager, _db_admin_audit
):
    from src.core.webhooks.exceptions import PermissionDeniedError

    tag = uuid.uuid4().hex[:8]
    owner = auth_manager.register(
        username=f"ska_goodowner_{tag}",
        email=f"ska_goodowner_{tag}@example.com",
        password="TestPass123!",
    )
    attacker = auth_manager.register(
        username=f"ska_attacker_{tag}",
        email=f"ska_attacker_{tag}@example.com",
        password="TestPass123!",
    )
    server = server_manager.create_server(owner.id, f"ska_server2_{tag}")
    channel = server_manager.get_channels(owner.id, server.id)[0]
    webhook = webhook_manager.create_webhook(
        user_id=owner.id, channel_id=channel.id, name=f"ska_hook2_{tag}"
    )

    before = {row["id"] for row in _audit_rows(db, attacker.id)}
    with pytest.raises(PermissionDeniedError):
        webhook_manager.rotate_signing_key(webhook.id, attacker.id)

    new_rows = [row for row in _audit_rows(db, attacker.id) if row["id"] not in before]
    assert new_rows == [], (
        "a refused rotation must not be recorded as a successful mutation, "
        f"got {new_rows!r}"
    )
