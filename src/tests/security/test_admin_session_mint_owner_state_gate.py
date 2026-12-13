"""Direct admin-session minting must not mint fresh credentials for a dead owner.

``SessionMixin.create_session`` performs the actual ``INSERT INTO
admin_sessions`` behind admin password login and every OTP completion
path, and is also exported as ``create_session(db, admin_id)``. Its
verifier, ``validate_session``, already refuses a session whose linked
``auth_users`` row is locked (``account_locked = 1``) or being deleted
(non-active ``deletion_status``), resolved by BOTH mappings (id equality
and the ``admin_users`` username link). But no login path re-checks that
live state before calling the mint helper, and the helper itself gated
nothing: a direct (or login-path) mint for a locked/frozen administrator
handed that dead account a fresh bearer secret that stayed dormant only
while the lock held and revived the moment an unlock cleared the flag or
a deletion was cancelled, inside its TTL. Gate the helper itself,
mirroring the verifier exactly -- including allowing a legitimately
absent ``auth_users`` row (bootstrap/test installs), which the verifier
also tolerates.
"""

import time
import uuid

import pytest

from src.core.admin.auth import create_session, validate_session
from src.core.auth.exceptions import AccountLockedError

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _fresh_id():
    return int(uuid.uuid4().hex[:15], 16) or 1


def _make_admin(db, auth_manager, username, admin_id=None):
    """Register an auth user and an admin row linked to it by username."""
    user = auth_manager.register(
        username=username,
        email=f"{username}@example.com",
        password="TestPass123!",
    )
    row = db.fetch_one("SELECT password_hash FROM auth_users WHERE id = ?", (user.id,))
    admin_id = int(admin_id) if admin_id is not None else _fresh_id()
    assert admin_id != int(user.id)
    db.execute(
        "INSERT INTO admin_users "
        "(id, username, password_hash, email, created_at, must_setup_otp) "
        "VALUES (?, ?, ?, ?, ?, 0)",
        (
            admin_id,
            username,
            row["password_hash"],
            f"{username}@example.com",
            int(time.time()),
        ),
    )
    return int(user.id), admin_id


def _admin_session_count(db, admin_id):
    row = db.fetch_one(
        "SELECT COUNT(*) AS c FROM admin_sessions WHERE admin_id = ?", (admin_id,)
    )
    return int(row["c"])


def test_direct_mint_rejects_locked_username_linked_owner(db, auth_manager):
    uid, admin_id = _make_admin(db, auth_manager, "mint_locked_probe")
    db.execute(
        "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (uid,)
    )
    before = _admin_session_count(db, admin_id)

    with pytest.raises(AccountLockedError, match="not active"):
        create_session(db, admin_id)

    assert _admin_session_count(db, admin_id) == before


def test_direct_mint_rejects_locked_id_equal_owner(db, auth_manager):
    user = auth_manager.register(
        username="mint_locked_idequal",
        email="mint_locked_idequal@example.com",
        password="TestPass123!",
    )
    uid = int(user.id)
    row = db.fetch_one("SELECT password_hash FROM auth_users WHERE id = ?", (uid,))
    db.execute(
        "INSERT INTO admin_users "
        "(id, username, password_hash, email, created_at, must_setup_otp) "
        "VALUES (?, ?, ?, ?, ?, 0)",
        (
            uid,
            "mint_locked_idequal",
            row["password_hash"],
            "mint_locked_idequal@example.com",
            int(time.time()),
        ),
    )
    db.execute("UPDATE auth_users SET account_locked = 1 WHERE id = ?", (uid,))
    before = _admin_session_count(db, uid)

    with pytest.raises(AccountLockedError, match="not active"):
        create_session(db, uid)

    assert _admin_session_count(db, uid) == before


def test_direct_mint_rejects_frozen_owner(db, auth_manager):
    uid, admin_id = _make_admin(db, auth_manager, "mint_frozen_probe")
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?", (uid,)
    )
    before = _admin_session_count(db, admin_id)

    with pytest.raises(AccountLockedError, match="not active"):
        create_session(db, admin_id)

    assert _admin_session_count(db, admin_id) == before


def test_direct_mint_still_mints_for_active_owner(db, auth_manager):
    """Non-vacuity: a live owner's direct mint and validation are unaffected."""
    _uid, admin_id = _make_admin(db, auth_manager, "mint_active_probe")

    token = create_session(db, admin_id)

    assert token
    assert validate_session(db, token) == admin_id
    assert _admin_session_count(db, admin_id) == 1


def test_direct_mint_allows_absent_auth_user(db):
    """Bootstrap installs have an admin row with no auth_users row; the
    verifier tolerates that absence, so the mint gate must too."""
    admin_id = _fresh_id()
    db.execute(
        "INSERT INTO admin_users "
        "(id, username, password_hash, email, created_at, must_setup_otp) "
        "VALUES (?, ?, ?, ?, ?, 0)",
        (
            admin_id,
            "mint_bootstrap_probe",
            "!",
            "mint_bootstrap_probe@example.com",
            int(time.time()),
        ),
    )

    token = create_session(db, admin_id)

    assert token
    assert validate_session(db, token) == admin_id
