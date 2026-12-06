"""An email change must retire 2FA backup (recovery) codes.

Email is the account's recovery identifier. ``ProfileMixin.update_user``
already treats an address change as a credential transition: it consumes
reset/verification links, revokes sessions, invalidates trusted devices and
deletes OAuth account links. A password change/reset also clears the 2FA
backup-code digests because they are standalone second factors that survive
the old password, but the email-change path left ``backup_codes_hash`` intact.
A code copied alongside the old recovery address therefore kept working after
the victim moved to a new address to reclaim the account.

Regression: changing the address must clear the stored digests and a fresh
2FA challenge must reject an old backup code. An unchanged-address edit must
not disturb live codes.
"""

import json
import uuid
from unittest.mock import patch

import pyotp
import pytest

from src.core.auth import totp as totp_module
from src.core.auth.exceptions import TwoFactorInvalidError
from src.tests._conftest.totp_clock import frozen_totp_time
from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]

CODES = ["A1B2-C3D4", "E5F6-G7H8"]
PASSWORD = "TestPass123!"


def _seed(auth_manager, label):
    name = f"{label}_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(name, f"{name}@example.com", PASSWORD)
    setup = auth_manager.setup_2fa(user.id)
    with frozen_totp_time():
        assert auth_manager.confirm_2fa(user.id, pyotp.TOTP(setup.secret).now()) is True
    db = auth_manager._get_manager()._db
    db.execute(
        "UPDATE auth_users SET backup_codes_hash = ? WHERE id = ?",
        (json.dumps(totp_module.hash_backup_codes(CODES)), user.id),
    )
    assert auth_manager.get_2fa_status(user.id).backup_codes_remaining == len(CODES)
    return user, db


def _new_email():
    return f"moved_{uuid.uuid4().hex[:8]}@example.com"


def test_email_change_retires_2fa_backup_codes(auth_manager):
    user, db = _seed(auth_manager, "sec59_email_bc")
    assert json.loads(
        db.fetch_one(
            "SELECT backup_codes_hash FROM auth_users WHERE id = ?", (user.id,)
        )["backup_codes_hash"]
    )  # non-vacuous precondition: codes are live before the switch

    auth_manager.update_user(user.id, email=_new_email())

    row = db.fetch_one(
        "SELECT backup_codes_hash FROM auth_users WHERE id = ?", (user.id,)
    )
    assert row["backup_codes_hash"] is None, (
        "2FA backup-code digests survived the email change"
    )
    assert auth_manager.get_2fa_status(user.id).backup_codes_remaining == 0

    # Prove the code itself is dead, not merely the column: a fresh challenge
    # minted after the change must reject the old backup code.
    challenge = auth_manager._get_manager()._create_2fa_challenge(
        user.id, None, None, None
    )
    with pytest.raises(TwoFactorInvalidError):
        auth_manager.complete_2fa(challenge.token, CODES[0])


def test_unchanged_address_edit_keeps_backup_codes(auth_manager):
    user, db = _seed(auth_manager, "sec59_control")

    auth_manager.update_user(user.id, email=user.email)
    auth_manager.update_user(user.id, username=f"renamed_{user.username}")

    row = db.fetch_one(
        "SELECT backup_codes_hash FROM auth_users WHERE id = ?", (user.id,)
    )
    assert json.loads(row["backup_codes_hash"]), (
        "non-credential profile edits must not retire live backup codes"
    )
    assert auth_manager.get_2fa_status(user.id).backup_codes_remaining == len(CODES)
