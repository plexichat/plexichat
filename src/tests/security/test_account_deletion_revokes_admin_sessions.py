"""Account deletion must retire admin-panel sessions.

``schedule_account_deletion`` freezes the account and calls ``logout_all``,
which revokes ``auth_sessions`` only. ``admin_sessions`` rows are a separate
bearer family: ``SessionMixin.validate_session`` authenticates them by token
hash + expiry, so a frozen (or later purged) admin's admin-panel token kept
full access for its whole lifetime. ``lock_user`` and the password paths
already delete those rows for BOTH mappings (id equality and the
username-linked admin row whose ``admin_users.id`` differs from
``auth_users.id``); the deletion transition must do the same, and validation
must fail closed on a frozen account even if a row survives (an older worker,
a rollback re-freeze, or a concurrent admin login).

These tests pin the schedule-time delete, the no-resurrection-on-cancel
property, and the validation-time guard.
"""

import time
import uuid

import pytest

from src.core.admin.auth import create_session, validate_session

pytestmark = [pytest.mark.security, pytest.mark.unit]

PASSWORD = "TestPass123!"


def _fresh_id():
    return int(uuid.uuid4().hex[:15], 16) or 1


def _make_admin(db, auth_manager, username, admin_id=None):
    """Register an auth user and a username-linked admin row for it.

    By default the admin row gets its OWN id (the username-linked mapping),
    not the auth user's id.
    """
    user = auth_manager.register(
        username=username,
        email=f"{username}@example.com",
        password=PASSWORD,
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


def test_schedule_deletion_revokes_username_linked_admin_session(db, auth_manager):
    uid, admin_id, token = _make_admin(db, auth_manager, "del_admin_probe")
    _control_uid, control_admin_id, control_token = _make_admin(
        db, auth_manager, "del_admin_control"
    )

    # Non-vacuous controls: both admin tokens are live before the freeze.
    assert validate_session(db, token) == admin_id
    assert validate_session(db, control_token) == control_admin_id
    assert _admin_session_count(db, admin_id) == 1

    assert auth_manager.schedule_account_deletion(uid, PASSWORD) is True

    row = db.fetch_one("SELECT deletion_status FROM auth_users WHERE id = ?", (uid,))
    assert row["deletion_status"] == "frozen"
    # The frozen admin's bearer is gone, not merely gated; the unrelated
    # admin's session is untouched.
    assert _admin_session_count(db, admin_id) == 0
    assert validate_session(db, token) is None
    assert _admin_session_count(db, control_admin_id) == 1
    assert validate_session(db, control_token) == control_admin_id

    # Cancelling the deletion must not resurrect the pre-freeze admin token.
    assert auth_manager.cancel_account_deletion(uid) is True
    assert validate_session(db, token) is None
    assert validate_session(db, control_token) == control_admin_id


def test_schedule_deletion_revokes_id_equal_admin_session(db, auth_manager):
    # The id-equal mapping (admin_users.id == auth_users.id).
    username = "del_admin_idequal"
    user = auth_manager.register(
        username=username,
        email=f"{username}@example.com",
        password=PASSWORD,
    )
    uid = int(user.id)
    row = db.fetch_one("SELECT password_hash FROM auth_users WHERE id = ?", (uid,))
    db.execute(
        "INSERT INTO admin_users "
        "(id, username, password_hash, email, created_at, must_setup_otp) "
        "VALUES (?, ?, ?, ?, ?, 0)",
        (
            uid,
            username,
            row["password_hash"],
            f"{username}@example.com",
            int(time.time()),
        ),
    )
    token = create_session(db, uid)
    assert validate_session(db, token) == uid
    assert _admin_session_count(db, uid) == 1

    assert auth_manager.schedule_account_deletion(uid, PASSWORD) is True

    assert _admin_session_count(db, uid) == 0
    assert validate_session(db, token) is None


def test_frozen_account_admin_session_is_rejected_at_validation(db, auth_manager):
    """Defense in depth: a surviving row must not authenticate a frozen owner.

    Simulates an admin session minted by an older worker (or surviving a
    rollback re-freeze) after the deletion transition: the row is present, but
    the authoritative auth account is frozen, so validation must fail closed.
    """
    uid, admin_id, token = _make_admin(db, auth_manager, "del_admin_validate")
    assert validate_session(db, token) == admin_id

    # Mimic the re-freeze/legacy-worker state: the auth account is frozen but
    # the admin session row was not retired.
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?", (uid,)
    )
    assert _admin_session_count(db, admin_id) == 1
    assert validate_session(db, token) is None
