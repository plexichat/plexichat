"""An expired lock cooldown must re-arm under continued distributed failures.

``_handle_failed_login`` flips ``account_locked`` only when it is currently 0.
The flag is cleared by a successful password/2FA verification or an operator
unlock, but *not* when ``locked_until`` elapses. A caller who keeps guessing
from several IPs after the first cooldown therefore never re-locks the account:
the conditional lock UPDATE is permanently gated on the stale flag and every
later guess is effectively unthrottled.

Non-vacuity: the test first establishes a real lock, then ages only
``locked_until`` into the past while leaving ``account_locked = 1``. Without the
pre-lock reset the second round leaves the expired deadline untouched.
"""

from __future__ import annotations

import uuid
from unittest.mock import patch

import pytest

from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _row(db, user_id):
    return db.fetch_one(
        "SELECT account_locked, locked_until FROM auth_users WHERE id = ?", (user_id,)
    )


def _registered_user(auth_manager):
    username = f"lock_rearm_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        auth_manager.register(username, f"{username}@example.com", "TestPass123!")
    return auth_manager.get_user_by_username(username)


def test_expired_lock_rearms_on_continued_distributed_failures(
    db, auth_manager
) -> None:
    user = _registered_user(auth_manager)
    mgr = auth_manager._get_manager()
    now = mgr._get_timestamp()

    # First lockout: threshold failures spanning the minimum two distinct IPs.
    for ip in ("198.51.100.10", "198.51.100.11", "198.51.100.10"):
        mgr._handle_failed_login(user.id, ip)

    row = _row(db, user.id)
    assert int(row["account_locked"]) == 1
    first_lock_until = row["locked_until"]
    assert first_lock_until > now

    # The cooldown elapses with no successful login, 2FA completion, or
    # operator unlock. The sticky flag is still 1 -- the vulnerable state.
    db.execute(
        "UPDATE auth_users SET locked_until = ? WHERE id = ?", (now - 1, user.id)
    )
    assert int(_row(db, user.id)["account_locked"]) == 1

    # Continued wrong-password failures from two new IPs must re-arm the lock.
    for ip in ("198.51.100.12", "198.51.100.13", "198.51.100.12"):
        mgr._handle_failed_login(user.id, ip)

    row = _row(db, user.id)
    assert int(row["account_locked"]) == 1
    assert row["locked_until"] > mgr._get_timestamp(), (
        "failures after cooldown expiry left the stale deadline in place: the "
        "account was never re-locked"
    )


def test_active_lock_is_not_shortened_by_more_failures(db, auth_manager) -> None:
    """The reset must apply only to an *expired* deadline, not a live lock."""
    user = _registered_user(auth_manager)
    mgr = auth_manager._get_manager()

    for ip in ("203.0.113.10", "203.0.113.11", "203.0.113.10"):
        mgr._handle_failed_login(user.id, ip)

    row = _row(db, user.id)
    assert int(row["account_locked"]) == 1
    original_until = row["locked_until"]
    assert original_until > mgr._get_timestamp()

    # More failures during the cooldown must not extend or clear the lock.
    mgr._handle_failed_login(user.id, "203.0.113.12")
    mgr._handle_failed_login(user.id, "203.0.113.13")

    row = _row(db, user.id)
    assert int(row["account_locked"]) == 1
    assert row["locked_until"] == original_until
