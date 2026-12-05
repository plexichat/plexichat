"""A rejected MFA setup confirmation must reach the encrypted audit sink.

``TwoFactorMixin.confirm_2fa`` raised ``TwoFactorInvalidError`` (or
``AuthError`` / ``UserNotFoundError``) on every setup refusal with no audit
row, while the successful confirmation writes a TWO_FACTOR_ENABLED row. The
public ``POST /2fa/confirm`` route collapses every refusal into a uniform
400/401 (429 on the guessing budget) and only logs it, hiding TOTP
brute-force and replay abuse from the operator trail. Each refusal now routes
through ``_log_audit`` with a fixed reason only.

Run with::

    pytest -n 0 -q src/tests/auth/test_mfa_setup_rejection_failed_audit.py
"""

import json
import uuid

import pyotp
import pytest

from src.core.auth.exceptions import AuthError, TwoFactorInvalidError
from src.core.auth.models import AuditEventType


IP = "203.0.113.77"


def _register(auth_manager, tag):
    return auth_manager.register(
        username=f"mfa_{tag}",
        email=f"mfa_{tag}@example.com",
        password="TestPass123!",
    )


def _failed_rows(db):
    return [
        dict(r)
        for r in db.fetch_all(
            "SELECT * FROM auth_audit_log "
            "WHERE event_type = ? AND success = 0 ORDER BY id",
            (AuditEventType.TWO_FACTOR_ENABLED.value,),
        )
    ]


def _new_rows(db, before):
    return [r for r in _failed_rows(db) if r["id"] not in before]


def _details(mgr, row):
    return json.loads(
        mgr.crypto.decrypt_data(row["details_encrypted"], context=str(row["id"]))
    )


def test_rejected_mfa_setup_code_emits_failed_audit(db, auth_manager):
    tag = uuid.uuid4().hex[:10]
    user = _register(auth_manager, tag)
    mgr = auth_manager._get_manager()
    auth_manager.setup_2fa(user.id)

    before = {r["id"] for r in _failed_rows(db)}
    with pytest.raises(TwoFactorInvalidError):
        auth_manager.confirm_2fa(user.id, "000000")

    rows = _new_rows(db, before)
    assert len(rows) == 1, (
        "a rejected MFA setup confirmation must emit exactly one failed "
        f"audit row, got {rows!r}"
    )
    row = rows[0]
    assert row["user_id"] == user.id
    assert row["success"] == 0
    details = _details(mgr, row)
    assert details == {"reason": "mfa_setup_invalid_code"}
    serialised = repr(rows) + repr(details)
    assert "000000" not in serialised
    assert user.email not in serialised
    assert IP not in serialised


def test_mfa_setup_not_initiated_emits_failed_audit(db, auth_manager):
    tag = uuid.uuid4().hex[:10]
    user = _register(auth_manager, tag)  # setup_2fa never called
    mgr = auth_manager._get_manager()

    before = {r["id"] for r in _failed_rows(db)}
    with pytest.raises(AuthError):
        auth_manager.confirm_2fa(user.id, "123456")

    rows = _new_rows(db, before)
    assert len(rows) == 1, (
        "a not-initiated MFA setup confirmation must emit exactly one failed "
        f"audit row, got {rows!r}"
    )
    assert rows[0]["user_id"] == user.id
    assert rows[0]["success"] == 0
    assert _details(mgr, rows[0]) == {"reason": "mfa_setup_not_initiated"}


def test_successful_mfa_setup_emits_no_failed_audit(db, auth_manager):
    tag = uuid.uuid4().hex[:10]
    user = _register(auth_manager, tag)
    setup = auth_manager.setup_2fa(user.id)

    before = {r["id"] for r in _failed_rows(db)}
    assert auth_manager.confirm_2fa(user.id, pyotp.TOTP(setup.secret).now()) is True
    assert _new_rows(db, before) == [], (
        "a successful MFA setup must not be recorded as a refusal"
    )
