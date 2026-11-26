"""A refused OAuth login must reach the encrypted audit sink.

``OAuthMixin.oauth_login`` returned ``AuthResult(status=FAILED, ...)`` (or
raised ``EmailNotVerifiedError``) on every account-state / gate refusal -- age
gate, user-creation failure, deletion-scheduled account, locked account,
unverified email -- with no audit row, while the success path and the
register-error branch are recorded. The public OAuth callback collapses every
refusal into a uniform 401/400 and only logs it, so repeated attempts against
a disabled or frozen account left no operator-trail record. Each refusal now
routes through ``_log_audit`` with a fixed reason only.

Run with::

    pytest -n 0 -q src/tests/auth/test_oauth_login_refusal_failed_audit.py
"""

import json
import uuid

import pytest

from src.core.auth.exceptions import EmailNotVerifiedError
from src.core.auth.models import AuditEventType, AuthStatus
from src.core.database import invalidate_pattern


IP = "203.0.113.77"


def _register(auth_manager, tag):
    return auth_manager.register(
        username=f"oaf_{tag}",
        email=f"oaf_{tag}@example.com",
        password="TestPass123!",
    )


def _link(db, mgr, user, provider, external_id):
    db.execute(
        "INSERT INTO auth_external_accounts "
        "(id, user_id, provider, external_id, created_at) VALUES (?, ?, ?, ?, ?)",
        (mgr._generate_id(), user.id, provider, external_id, mgr._get_timestamp()),
    )


def _failed_rows(db):
    return [
        dict(r)
        for r in db.fetch_all(
            "SELECT * FROM auth_audit_log "
            "WHERE event_type = ? AND success = 0 ORDER BY id",
            (AuditEventType.LOGIN_FAILED.value,),
        )
    ]


def _new_rows(db, before):
    return [r for r in _failed_rows(db) if r["id"] not in before]


def _details(mgr, row):
    return json.loads(
        mgr.crypto.decrypt_data(row["details_encrypted"], context=str(row["id"]))
    )


def test_locked_account_oauth_refusal_emits_failed_audit(db, auth_manager):
    tag = uuid.uuid4().hex[:10]
    external_id = f"oaf-locked-{tag}"
    user = _register(auth_manager, tag)
    mgr = auth_manager._get_manager()
    _link(db, mgr, user, "google", external_id)
    db.execute(
        "UPDATE auth_users SET account_locked = 1, locked_until = ? WHERE id = ?",
        (mgr._get_timestamp() + 600_000, user.id),
    )
    invalidate_pattern("user_data:*")

    before = {r["id"] for r in _failed_rows(db)}
    result = auth_manager.oauth_login(
        provider="google", external_id=external_id, ip_address=IP
    )

    assert result.status == AuthStatus.FAILED
    assert "locked" in result.message.lower()
    rows = _new_rows(db, before)
    assert len(rows) == 1, (
        "a refused OAuth login against a locked account must emit exactly one "
        f"failed audit row, got {rows!r}"
    )
    row = rows[0]
    assert row["user_id"] == user.id
    assert row["success"] == 0
    details = _details(mgr, row)
    assert details == {"reason": "oauth_account_locked"}
    serialised = repr(rows) + repr(details)
    assert external_id not in serialised
    assert user.email not in serialised
    assert IP not in serialised


def test_frozen_account_oauth_refusal_emits_failed_audit(db, auth_manager):
    tag = uuid.uuid4().hex[:10]
    external_id = f"oaf-frozen-{tag}"
    user = _register(auth_manager, tag)
    mgr = auth_manager._get_manager()
    _link(db, mgr, user, "google", external_id)
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?", (user.id,)
    )
    invalidate_pattern("user_data:*")

    before = {r["id"] for r in _failed_rows(db)}
    result = auth_manager.oauth_login(
        provider="google", external_id=external_id, ip_address=IP
    )

    assert result.status == AuthStatus.FAILED
    assert "deletion" in result.message.lower()
    rows = _new_rows(db, before)
    assert len(rows) == 1, (
        "a refused OAuth login against a deletion-scheduled account must emit "
        f"exactly one failed audit row, got {rows!r}"
    )
    row = rows[0]
    assert row["user_id"] == user.id
    details = _details(mgr, row)
    assert details == {"reason": "oauth_account_scheduled_for_deletion"}
    serialised = repr(rows) + repr(details)
    assert external_id not in serialised
    assert user.email not in serialised
    assert IP not in serialised


def test_age_gate_oauth_refusal_emits_unattributed_failed_audit(db, auth_manager):
    mgr = auth_manager._get_manager()
    old_accounts = mgr._config.get("accounts", {})
    mgr._config["accounts"] = {**old_accounts, "age_gate_enabled": True}
    tag = uuid.uuid4().hex[:10]
    try:
        before = {r["id"] for r in _failed_rows(db)}
        result = auth_manager.oauth_login(
            provider="google",
            external_id=f"oaf-age-{tag}",
            email=f"oaf-age-{tag}@example.com",
            ip_address=IP,
        )
        assert result.status == AuthStatus.FAILED
        rows = _new_rows(db, before)
        assert len(rows) == 1, (
            "an age-gate refusal must emit exactly one failed audit row, "
            f"got {rows!r}"
        )
        row = rows[0]
        # No account exists yet, so this refusal cannot be attributed.
        assert row["user_id"] is None
        assert _details(mgr, row) == {"reason": "oauth_age_verification_required"}
    finally:
        mgr._config["accounts"] = old_accounts


def test_unverified_email_oauth_refusal_emits_failed_audit(db, auth_manager):
    mgr = auth_manager._get_manager()
    old_accounts = mgr._config.get("accounts", {})
    mgr._config["accounts"] = {
        **old_accounts,
        "require_email_verification": True,
    }
    tag = uuid.uuid4().hex[:10]
    external_id = f"oaf-unverified-{tag}"
    user = _register(auth_manager, tag)
    _link(db, mgr, user, "google", external_id)
    try:
        before = {r["id"] for r in _failed_rows(db)}
        with pytest.raises(EmailNotVerifiedError):
            auth_manager.oauth_login(
                provider="google", external_id=external_id, ip_address=IP
            )
        rows = _new_rows(db, before)
        assert len(rows) == 1, (
            "an unverified-email OAuth refusal must emit exactly one failed "
            f"audit row, got {rows!r}"
        )
        row = rows[0]
        assert row["user_id"] == user.id
        assert _details(mgr, row) == {"reason": "oauth_email_not_verified"}
    finally:
        mgr._config["accounts"] = old_accounts


def test_successful_oauth_login_emits_no_failed_audit(db, auth_manager):
    tag = uuid.uuid4().hex[:10]
    external_id = f"oaf-ok-{tag}"
    user = _register(auth_manager, tag)
    mgr = auth_manager._get_manager()
    _link(db, mgr, user, "google", external_id)

    before = {r["id"] for r in _failed_rows(db)}
    result = auth_manager.oauth_login(
        provider="google", external_id=external_id, ip_address=IP
    )
    assert result.status == AuthStatus.SUCCESS
    assert _new_rows(db, before) == [], (
        "a successful OAuth login must not be recorded as a refusal"
    )
