"""High-privilege account lock must refresh every cached view of account state.

``admin.users.lock_user`` writes ``auth_users.account_locked = 1`` (a privilege
revocation: every live session, bot grant and OAuth grant is consumed), but it
only drops the ``token_verify:*`` verdict namespace.  The auth manager also
memoises the whole ``auth_users`` row -- including ``account_locked`` and the
permission map -- under ``user_data:{uid}`` for 60s and under
``user_by_username:{name}`` for 300s.  Authentication gates such as the OAuth
login path consult that cached ``User`` for the account-state decision, so a
locked account keeps a warm ``account_locked=False`` snapshot and can mint a
fresh session until the TTL lapses.

This is the same stale-privilege class as a role edit forgetting the auth cache
families, triggered here by a HIGH-PRIVILEGE account-state write rather than a
role mutation.  The test is non-vacuous: it proves the cache was warm with the
pre-lock verdict and that the authoritative row really is locked before it
asserts the cache reflects the write on the very next read.
"""

import uuid
from unittest.mock import patch

import pytest

from src.core import admin as admin_core
from src.core.admin import users as admin_users

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _make_user(auth_manager, suffix):
    from src.utils import encryption

    name = f"lockcache_{suffix}_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth_manager.register(name, f"{name}@example.com", "TestPass123!")


def test_lock_user_drops_stale_cached_account_state(db, auth_manager):
    user = _make_user(auth_manager, "lock")

    # Warm the user-data cache as an ordinary authentication lookup does.
    warmed = auth_manager.get_user(user.id)
    assert warmed is not None and warmed.account_locked is False
    assert auth_manager.get_user(user.id).account_locked is False

    # High-privilege write: the admin locks/suspends this account.
    assert admin_users.lock_user(db, user.id) is True

    # Non-vacuity: the authoritative row really changed.
    row = db.fetch_one(
        "SELECT account_locked FROM auth_users WHERE id = ?", (user.id,)
    )
    assert int(row["account_locked"]) == 1

    # The next read must see the revocation, not the pre-lock cached verdict.
    assert auth_manager.get_user(user.id).account_locked is True


def test_unlock_user_drops_stale_cached_account_state(db, auth_manager):
    user = _make_user(auth_manager, "unlock")
    assert admin_users.lock_user(db, user.id) is True

    # Warm the cache while the account is still locked.
    assert auth_manager.get_user(user.id).account_locked is True

    assert admin_users.unlock_user(db, user.id) is True
    row = db.fetch_one(
        "SELECT account_locked FROM auth_users WHERE id = ?", (user.id,)
    )
    assert int(row["account_locked"]) == 0

    # A just-unlocked account must no longer read as locked from cache.
    assert auth_manager.get_user(user.id).account_locked is False


def test_lock_user_via_admin_facade_uses_same_choked_path(db, auth_manager, monkeypatch):
    """The route calls the facade, so the fix must live in the core write."""
    user = _make_user(auth_manager, "facade")
    assert auth_manager.get_user(user.id).account_locked is False

    # Bind the admin facade to this test's db (the real facade uses a global).
    monkeypatch.setattr(admin_core, "_get_db", lambda: db)
    assert admin_core.lock_user(user.id, 60) is True

    assert auth_manager.get_user(user.id).account_locked is True
