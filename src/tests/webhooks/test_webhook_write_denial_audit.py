"""Refused webhook management writes must reach the forced admin audit sink.

``WebhookCRUDMixin.update_webhook`` and ``WebhookCRUDMixin.regenerate_token``
rejected a caller without ``webhooks.manage`` by raising
``PermissionDeniedError`` (mapped to HTTP 403) while leaving no audit row, even
though the sibling ``delete_webhook`` refusal is recorded through the forced
sink. These are authorization-boundary failures and must stay queryable in
``admin_audit_log`` with one fixed, sanitized reason code.

Run with::

    pytest -n 0 -q src/tests/webhooks/test_webhook_write_denial_audit.py
"""

import uuid

import pytest

import utils.config as config
from src.core.webhooks.exceptions import PermissionDeniedError

pytestmark = pytest.mark.unit

UPDATE_ACTION = "webhook.update"
REGEN_ACTION = "webhook.regenerate"
REASON = "not_allowed"


@pytest.fixture
def _db_admin_audit(monkeypatch):
    """Force the shared audit sink to write a queryable DB row (no file log)."""
    real_get = config.get

    def _get(key, default=None):
        if key == "admin_ui":
            return {"audit": {"log_to_database": True, "log_to_file": False}}
        return real_get(key, default)

    monkeypatch.setattr(config, "get", _get)


def _audit_rows(db, admin_id, action):
    return [
        dict(row)
        for row in db.fetch_all(
            "SELECT * FROM admin_audit_log WHERE admin_id = ? AND action = ?",
            (admin_id, action),
        )
    ]


def _register(auth_manager, tag, role):
    return auth_manager.register(
        username=f"z92_{role}_{tag}",
        email=f"z92_{role}_{tag}@example.com",
        password="TestPass123!",
    )


def _new_webhook(server_manager, webhook_manager, tag, owner):
    server = server_manager.create_server(owner.id, f"z92_server_{tag}")
    channel = server_manager.get_channels(owner.id, server.id)[0]
    return webhook_manager.create_webhook(
        user_id=owner.id, channel_id=channel.id, name=f"z92_hook_{tag}"
    )


def _assert_failed_row(rows, webhook):
    denied = [row for row in rows if row["status"] == "failed"]
    assert len(denied) == 1, (
        "a refused webhook write must emit exactly one failed admin audit "
        f"row, got {rows!r}"
    )
    row = denied[0]
    assert row["target_type"] == "webhook"
    assert int(row["target_id"]) == int(webhook.id)
    assert REASON in (row["details"] or "")
    # The sink stays sanitized: no webhook token, no permission payload.
    serialised = repr(rows)
    assert webhook.token not in serialised
    assert "permissions" not in serialised


def test_update_denial_emits_failed_admin_audit(
    db, auth_manager, server_manager, webhook_manager, _db_admin_audit
):
    tag = uuid.uuid4().hex[:8]
    owner = _register(auth_manager, tag, "owner")
    attacker = _register(auth_manager, tag, "attacker")
    webhook = _new_webhook(server_manager, webhook_manager, tag, owner)

    before = {row["id"] for row in _audit_rows(db, attacker.id, UPDATE_ACTION)}
    with pytest.raises(PermissionDeniedError):
        webhook_manager.update_webhook(attacker.id, webhook.id, name="hijacked")
    rows = [
        row
        for row in _audit_rows(db, attacker.id, UPDATE_ACTION)
        if row["id"] not in before
    ]
    _assert_failed_row(rows, webhook)

    # Fail closed: the victim's webhook name is unchanged.
    stored = db.fetch_one(
        "SELECT name FROM webhook_webhooks WHERE id = ?", (webhook.id,)
    )
    assert stored["name"] == webhook.name


def test_regenerate_denial_emits_failed_admin_audit(
    db, auth_manager, server_manager, webhook_manager, _db_admin_audit
):
    tag = uuid.uuid4().hex[:8]
    owner = _register(auth_manager, tag, "owner2")
    attacker = _register(auth_manager, tag, "attacker2")
    webhook = _new_webhook(server_manager, webhook_manager, tag, owner)

    before = {row["id"] for row in _audit_rows(db, attacker.id, REGEN_ACTION)}
    with pytest.raises(PermissionDeniedError):
        webhook_manager.regenerate_token(attacker.id, webhook.id)
    rows = [
        row
        for row in _audit_rows(db, attacker.id, REGEN_ACTION)
        if row["id"] not in before
    ]
    _assert_failed_row(rows, webhook)


def test_owner_writes_still_succeed_without_failed_rows(
    db, auth_manager, server_manager, webhook_manager, _db_admin_audit
):
    """Control: legitimate owner paths are unaffected."""
    tag = uuid.uuid4().hex[:8]
    owner = _register(auth_manager, tag, "goodowner")
    webhook = _new_webhook(server_manager, webhook_manager, tag, owner)

    updated = webhook_manager.update_webhook(owner.id, webhook.id, name="renamed")
    assert updated.name == "renamed"
    assert webhook_manager.regenerate_token(owner.id, webhook.id).token
    failed = [
        row
        for action in (UPDATE_ACTION, REGEN_ACTION)
        for row in _audit_rows(db, owner.id, action)
        if row["status"] == "failed"
    ]
    assert failed == []
