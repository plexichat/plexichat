"""Backup-code use and regeneration must reach the encrypted auth audit sink.

``AuditEventType.TWO_FACTOR_BACKUP_USED`` / ``TWO_FACTOR_BACKUP_REGENERATED``
existed but were never emitted: redeeming a recovery code in ``complete_2fa``
and minting a fresh set in ``regenerate_backup_codes`` changed the account's
second-factor state without leaving an ``auth_audit_log`` row.

These tests drive the real manager/DB/crypto path and assert exactly one
successful row per event, attributed to the account, with no backup code (or
digest of one) captured in the row.

Run with::

    pytest -n 0 -q src/tests/auth/test_2fa_backup_code_audit.py
"""

import json
import uuid

import pyotp
import pytest

from src.core.auth import totp as totp_module
from src.core.auth.exceptions import TwoFactorInvalidError
from src.core.auth.managers.twofactor import clear_twofa_attempts
from src.core.auth.models import AuditEventType, AuthStatus

PASSWORD = "TestPass123!"


def _make_user(auth_manager):
    mgr = auth_manager._get_manager()
    mgr.email_sender = None
    unique = uuid.uuid4().hex[:12]
    user = mgr.register(
        f"backup_audit_{unique}", f"backup_audit_{unique}@test.local", PASSWORD
    )
    setup = mgr.setup_2fa(user.id)
    assert mgr.confirm_2fa(user.id, pyotp.TOTP(setup.secret).now()) is True
    return mgr, user


def _seed_backup_codes(mgr, user, codes):
    mgr._db.execute(
        "UPDATE auth_users SET backup_codes_hash = ? WHERE id = ?",
        (json.dumps(totp_module.hash_backup_codes(codes)), user.id),
    )


def _challenge(mgr, user):
    clear_twofa_attempts()
    result = mgr.login(user.username, PASSWORD)
    assert result.status is AuthStatus.TWO_FACTOR_REQUIRED
    return result.challenge_token


def _rows(db, event, user_id):
    return [
        dict(row)
        for row in db.fetch_all(
            "SELECT * FROM auth_audit_log WHERE event_type = ? AND user_id = ? "
            "ORDER BY id",
            (event.value, user_id),
        )
    ]


def test_backup_code_use_emits_one_success_audit_row(auth_manager, db):
    mgr, user = _make_user(auth_manager)
    code = "ABCD-EFGH"
    _seed_backup_codes(mgr, user, [code, "0123-4567"])
    challenge = _challenge(mgr, user)

    before = {
        row["id"] for row in _rows(db, AuditEventType.TWO_FACTOR_BACKUP_USED, user.id)
    }
    result = mgr.complete_2fa(challenge, code)
    assert result.status is AuthStatus.SUCCESS

    new_rows = [
        row
        for row in _rows(db, AuditEventType.TWO_FACTOR_BACKUP_USED, user.id)
        if row["id"] not in before
    ]
    assert len(new_rows) == 1, (
        f"redeeming one backup code must emit exactly one audit row, got {new_rows!r}"
    )
    row = new_rows[0]
    assert row["success"] == 1
    assert row["event_type"] == AuditEventType.TWO_FACTOR_BACKUP_USED.value

    serialised = repr(new_rows)
    assert code not in serialised
    for digest in totp_module.hash_backup_codes([code, "0123-4567"]):
        assert digest not in serialised


def test_backup_code_regeneration_emits_one_success_audit_row(auth_manager, db):
    mgr, user = _make_user(auth_manager)

    before = {
        row["id"]
        for row in _rows(db, AuditEventType.TWO_FACTOR_BACKUP_REGENERATED, user.id)
    }
    codes = mgr.regenerate_backup_codes(user.id, PASSWORD)
    assert codes

    new_rows = [
        row
        for row in _rows(db, AuditEventType.TWO_FACTOR_BACKUP_REGENERATED, user.id)
        if row["id"] not in before
    ]
    assert len(new_rows) == 1, (
        f"regenerating backup codes must emit exactly one audit row, got {new_rows!r}"
    )
    assert new_rows[0]["success"] == 1

    serialised = repr(new_rows)
    for code in codes:
        assert code not in serialised
    for digest in totp_module.hash_backup_codes(codes):
        assert digest not in serialised


def test_rejected_backup_code_emits_no_use_audit_row(auth_manager, db):
    mgr, user = _make_user(auth_manager)
    _seed_backup_codes(mgr, user, ["ABCD-EFGH"])
    challenge = _challenge(mgr, user)

    before = len(_rows(db, AuditEventType.TWO_FACTOR_BACKUP_USED, user.id))
    with pytest.raises(TwoFactorInvalidError):
        mgr.complete_2fa(challenge, "WRNG-CODE")

    assert len(_rows(db, AuditEventType.TWO_FACTOR_BACKUP_USED, user.id)) == before
