"""An admin password rotation must retire backup codes and pending 2FA challenges.

Admin accounts carry both an ``admin_users`` row and a main-app ``auth_users``
row (linked by username). The admin rotation helpers wrote the new password
hashes and revoked sessions, trusted devices, OAuth grants and email tokens,
but left the backup (recovery) code digests on both rows and any pending
main-app 2FA challenge. Backup codes are standalone second factors -- redeeming
one needs no TOTP secret -- and a pending 2FA challenge is a bearer credential
minted only after a successful password check, so both survived the very
rotation meant to re-secure the account. The user-facing password change/reset
paths already clear them; this pins the admin path to the same invariant.
"""

import json
import time
import uuid
from unittest.mock import MagicMock, patch

import pyotp
import pytest

from src.core.admin.auth import otp_mixin as om
from src.core.admin.auth.password_mixin import PasswordMixin
from src.core.auth import totp as totp_module
from src.core.auth.exceptions import TwoFactorInvalidError
from src.tests._conftest.totp_clock import frozen_totp_time
from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]

ADMIN_CODES = ["ADMN-0001", "ADMN-0002"]
USER_CODES = ["A1B2-C3D4", "E5F6-G7H8"]
STRONG_PASSWORD = "Cf7!vL2qP9xR4zM8bK3t"


def _seed_admin_with_backup_codes(db, auth_manager, label):
    """Register a linked auth/admin account carrying live backup codes."""
    username = f"{label}_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username, f"{username}@example.com", "TestPass123!"
        )
    setup = auth_manager.setup_2fa(user.id)
    with frozen_totp_time():
        assert auth_manager.confirm_2fa(user.id, pyotp.TOTP(setup.secret).now()) is True
    db.execute(
        "UPDATE auth_users SET backup_codes_hash = ? WHERE id = ?",
        (json.dumps(totp_module.hash_backup_codes(USER_CODES)), user.id),
    )
    # The linked admin row carries its own (separate) set of backup codes.
    db.execute(
        "INSERT INTO admin_users "
        "(id, username, password_hash, email, totp_secret, totp_enabled, "
        "backup_codes_hash, created_at, must_setup_otp) "
        "VALUES (?, ?, ?, ?, ?, 1, ?, 0, 0)",
        (
            user.id,
            username,
            "fake_hash_$test",
            f"{username}@example.com",
            pyotp.random_base32(),
            json.dumps(totp_module.hash_backup_codes(ADMIN_CODES)),
        ),
    )
    # A pending main-app 2FA challenge minted under the old credential.
    challenge_id = int(uuid.uuid4().hex[:14], 16) or 1
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_2fa_challenges "
        "(id, user_id, token_hash, created_at, expires_at, used) "
        "VALUES (?, ?, ?, ?, ?, 0)",
        (challenge_id, user.id, "pending-challenge-hash", now, now + 300_000),
    )
    return user, challenge_id


def _admin_backup_codes(db, admin_id):
    return db.fetch_one(
        "SELECT backup_codes, backup_codes_hash FROM admin_users WHERE id = ?",
        (admin_id,),
    )


def test_admin_password_rotation_retires_backup_codes_and_challenge(
    db, auth_manager, monkeypatch
):
    user, challenge_id = _seed_admin_with_backup_codes(db, auth_manager, "adm_bc")

    # Non-vacuous controls: both digest lists and the challenge are live before.
    assert json.loads(
        db.fetch_one(
            "SELECT backup_codes_hash FROM auth_users WHERE id = ?", (user.id,)
        )["backup_codes_hash"]
    )
    assert json.loads(_admin_backup_codes(db, user.id)["backup_codes_hash"])
    assert (
        int(
            db.fetch_one(
                "SELECT used FROM auth_2fa_challenges WHERE id = ?", (challenge_id,)
            )["used"]
        )
        == 0
    )

    mixin = PasswordMixin()
    mixin._db = db
    ok, message = mixin.set_password(user.id, STRONG_PASSWORD)
    assert ok is True, message

    # Both linked rows lose their backup-code digests...
    assert (
        db.fetch_one(
            "SELECT backup_codes_hash FROM auth_users WHERE id = ?", (user.id,)
        )["backup_codes_hash"]
        is None
    )
    admin_row = _admin_backup_codes(db, user.id)
    assert admin_row["backup_codes_hash"] is None
    assert admin_row["backup_codes"] is None
    # ...and the pending challenge is consumed.
    assert (
        int(
            db.fetch_one(
                "SELECT used FROM auth_2fa_challenges WHERE id = ?", (challenge_id,)
            )["used"]
        )
        == 1
    )

    # Prove the codes themselves are dead, not merely the columns: a fresh
    # main-app challenge must reject the old user backup code.
    challenge = auth_manager._get_manager()._create_2fa_challenge(
        user.id, None, None, None
    )
    with pytest.raises(TwoFactorInvalidError):
        auth_manager.complete_2fa(challenge.token, USER_CODES[0])

    # The admin-panel login path must reject the old admin backup code too.
    monkeypatch.setattr(om, "_validate_otp_challenge", lambda *a, **k: True)
    monkeypatch.setattr(om, "_consume_otp_challenge", lambda *a, **k: None)
    monkeypatch.setattr(om, "_check_otp_attempt_limit", lambda *a, **k: True)
    otp = object.__new__(om.OTPMixin)
    otp._db = db
    otp.create_session = MagicMock(return_value="admin-session")
    otp.check_password_change_required = MagicMock(return_value=False)

    result = otp.verify_otp(user.id, ADMIN_CODES[0], "challenge")

    assert result.success is False
    otp.create_session.assert_not_called()
