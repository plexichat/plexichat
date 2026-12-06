"""An account lock must retire admin-panel sessions, not merely gate them.

``lock_user`` is the ban/suspend primitive behind ``POST /admin/security/lock-user``.
It permanently consumes OAuth grants/codes, bot credentials, email tokens and
auth sessions, but it never deleted ``admin_sessions`` rows. ``validate_session``
only gates those rows on ``auth_users.account_locked`` for the id-equal mapping
(``u.id = s.admin_id``), so (a) a pre-lock admin token resurrects when a timed
lock expires or the account is unlocked, and (b) a username-linked admin
(``admin_users.id != auth_users.id``) is never gated at all and keeps full
admin access throughout the lock. Pin the rows to the lock transition.
"""

import time
import uuid

import pytest

from src.core.admin.auth import create_session, validate_session
from src.core.admin.users import lock_user, unlock_user

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _fresh_id():
    return int(uuid.uuid4().hex[:15], 16) or 1


def _make_admin(db, auth_manager, username, admin_id=None):
    """Register an auth user and an admin row linked to it by username.

    By default the admin row gets its OWN id (the username-linked mapping the
    password paths resolve), not the auth user's id.
    """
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
    return int(user.id), admin_id, create_session(db, admin_id)


def _admin_session_count(db, admin_id):
    row = db.fetch_one(
        "SELECT COUNT(*) AS c FROM admin_sessions WHERE admin_id = ?", (admin_id,)
    )
    return int(row["c"])


def test_lock_revokes_username_linked_admin_session_and_it_does_not_resurrect(
    db, auth_manager
):
    uid, admin_id, token = _make_admin(db, auth_manager, "lock_admin_probe")
    _control_uid, control_admin_id, control_token = _make_admin(
        db, auth_manager, "lock_admin_control"
    )

    # Non-vacuous controls: both admin tokens are live before the lock.
    assert validate_session(db, token) == admin_id
    assert validate_session(db, control_token) == control_admin_id
    assert _admin_session_count(db, admin_id) == 1

    assert lock_user(db, uid, 3600, auth_manager) is True
    assert (
        int(
            db.fetch_one("SELECT account_locked FROM auth_users WHERE id = ?", (uid,))[
                "account_locked"
            ]
        )
        == 1
    )

    # The locked account's admin bearer is gone, not just gated; the
    # unrelated admin's session is untouched.
    assert _admin_session_count(db, admin_id) == 0
    assert validate_session(db, token) is None
    assert _admin_session_count(db, control_admin_id) == 1
    assert validate_session(db, control_token) == control_admin_id

    # Unlocking must not resurrect the pre-lock admin token.
    unlock_user(db, uid)
    assert validate_session(db, token) is None
    assert validate_session(db, control_token) == control_admin_id


def test_lock_revokes_id_equal_admin_session(db, auth_manager):
    # The id-equal mapping (admin_users.id == auth_users.id): the row must be
    # deleted so a later unlock cannot resurrect it either.
    user = auth_manager.register(
        username="lock_admin_idequal",
        email="lock_admin_idequal@example.com",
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
            "lock_admin_idequal",
            row["password_hash"],
            "lock_admin_idequal@example.com",
            int(time.time()),
        ),
    )
    token = create_session(db, uid)
    assert validate_session(db, token) == uid
    assert _admin_session_count(db, uid) == 1

    assert lock_user(db, uid, 3600, auth_manager) is True

    assert _admin_session_count(db, uid) == 0
    assert validate_session(db, token) is None
