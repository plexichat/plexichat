"""Password change/reset must invalidate 2FA backup (recovery) codes.

Backup codes are standalone second factors: redeeming one does not require the
TOTP secret, so a code copied together with the old password keeps working as
a recovery credential after the victim rotates that password. ``change_password``
and ``reset_password`` already revoke sessions, reset links and trusted devices,
but left ``auth_users.backup_codes_hash`` intact. Pin both credential
transitions to clear the stored digests in the same write as the new hash.
"""

import json
import time
import uuid
from unittest.mock import patch

import pyotp
import pytest

from src.core.auth import totp as totp_module
from src.core.auth.exceptions import TwoFactorInvalidError
from src.core.auth.tokens import create_email_token
from src.tests._conftest.totp_clock import frozen_totp_time
from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]

CODES = ["A1B2-C3D4", "E5F6-G7H8"]
OLD_PASSWORD = "TestPass123!"


def _seed_2fa_with_known_codes(auth_manager, username):
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username, f"{username}@example.com", OLD_PASSWORD
        )
    setup = auth_manager.setup_2fa(user.id)
    with frozen_totp_time():
        assert auth_manager.confirm_2fa(user.id, pyotp.TOTP(setup.secret).now()) is True
    db = auth_manager._get_manager()._db
    db.execute(
        "UPDATE auth_users SET backup_codes_hash = ? WHERE id = ?",
        (json.dumps(totp_module.hash_backup_codes(CODES)), user.id),
    )
    return user, db


def _assert_codes_invalidated(auth_manager, db, user_id):
    row = db.fetch_one(
        "SELECT backup_codes_hash FROM auth_users WHERE id = ?", (user_id,)
    )
    assert row["backup_codes_hash"] is None, "backup-code digests survived rotation"
    assert auth_manager.get_2fa_status(user_id).backup_codes_remaining == 0

    # A freshly minted challenge proves the code itself is dead rather than
    # the challenge being stale: complete_2fa must reject the old backup code.
    challenge = auth_manager._get_manager()._create_2fa_challenge(
        user_id, None, None, None
    )
    with pytest.raises(TwoFactorInvalidError):
        auth_manager.complete_2fa(challenge.token, CODES[0])


def test_change_password_invalidates_2fa_backup_codes(auth_manager):
    user, db = _seed_2fa_with_known_codes(auth_manager, "sec47_change_pw")
    row = db.fetch_one(
        "SELECT backup_codes_hash FROM auth_users WHERE id = ?", (user.id,)
    )
    assert json.loads(row["backup_codes_hash"])  # non-vacuous precondition

    assert (
        auth_manager.change_password(user.id, OLD_PASSWORD, "NewSecure456!") is True
    )
    _assert_codes_invalidated(auth_manager, db, user.id)


def test_reset_password_invalidates_2fa_backup_codes(auth_manager):
    user, db = _seed_2fa_with_known_codes(auth_manager, "sec47_reset_pw")
    row = db.fetch_one(
        "SELECT backup_codes_hash FROM auth_users WHERE id = ?", (user.id,)
    )
    assert json.loads(row["backup_codes_hash"])  # non-vacuous precondition

    token_id = int(uuid.uuid4().hex[:15], 16) or 1
    full_token, token_hash = create_email_token(token_id)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_email_tokens "
        "(id, user_id, token_hash, token_type, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (token_id, user.id, token_hash, "reset_password", now, now + 3600 * 1000),
    )

    assert auth_manager.reset_password(full_token, "ResetSecure789!") is True
    _assert_codes_invalidated(auth_manager, db, user.id)
