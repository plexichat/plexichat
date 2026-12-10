"""An admin password rotation must retire the linked account's trusted devices.

Admin accounts carry both an ``admin_users`` row and a main-app ``auth_users``
row (linked by username). ``_sync_password_to_auth_users`` writes the rotated
hash into that auth row and revokes its sessions, email tokens and OAuth
grants/codes, but left the ``trusted`` flag on ``auth_devices`` intact. A
trusted device skips the 2FA challenge at login with only the password, so a
lost/stolen remembered device kept its permanent second-factor bypass after
the very rotation meant to re-secure the account. The user-facing password
change/reset paths already retire trusted devices; this pins the admin path
to the same invariant.
"""

import uuid
from unittest.mock import patch

import pytest

from src.core.admin.auth import helpers
from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _register_with_trusted_device(auth_manager, username, fingerprint):
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username, f"{username}@example.com", "TestPass123!"
        )
    # A login from this fingerprint creates the known-device row that
    # trust_device is allowed to mark (unknown fingerprints are refused).
    with patch.object(encryption, "verify_password", return_value=True):
        auth_manager.login(
            username, "TestPass123!", device_info={"fingerprint": fingerprint}
        )
    assert auth_manager.trust_device(user.id, fingerprint) is True
    return user


def test_admin_password_sync_retires_trusted_devices(db, auth_manager, monkeypatch):
    username = f"adm_trust_{uuid.uuid4().hex[:8]}"
    other = f"adm_trust_other_{uuid.uuid4().hex[:8]}"
    fp = "adminrotationdevicefp1"
    other_fp = "adminrotationdevicefp2"
    user = _register_with_trusted_device(auth_manager, username, fp)
    other_user = _register_with_trusted_device(auth_manager, other, other_fp)

    # Non-vacuous control: both devices are trusted before the rotation.
    assert auth_manager.is_trusted_device(user.id, fp) is True
    assert auth_manager.is_trusted_device(other_user.id, other_fp) is True

    monkeypatch.setattr("src.core.database.invalidate_pattern", lambda _p: None)
    helpers._sync_password_to_auth_users(db, username, "new_admin_hash")

    assert auth_manager.is_trusted_device(user.id, fp) is False, (
        "admin password rotation must retire trusted devices"
    )
    row = db.fetch_one(
        "SELECT trusted, trusted_at FROM auth_devices WHERE user_id = ? AND fingerprint = ?",
        (user.id, fp),
    )
    assert row is not None
    assert int(row["trusted"]) == 0
    assert row["trusted_at"] is None
    # Scoped: another account's remembered device is untouched.
    assert auth_manager.is_trusted_device(other_user.id, other_fp) is True
