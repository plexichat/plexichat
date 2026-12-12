"""Direct session minting must not mint fresh credentials for a dead owner.

``LifecycleMixin._create_session`` performs the actual ``INSERT INTO
auth_sessions`` behind password login, ``create_session_for_user``, OAuth,
passkey, 2FA completion and session-id rotation. Every production caller
re-reads the owner's LIVE account state before calling it, but the mint
helper itself gated nothing: a direct call (the helper is exercised as an
entry point throughout the auth tests) minted a fresh, long-lived bearer
session for a locked, being-deleted, or missing owner -- a credential that
revived the moment the lockout lapsed or a deletion was cancelled. Gate the
helper itself, as the last line of defence, mirroring the WS-ticket,
bot-token and OAuth ``_create_token`` mint gates. An elapsed failed-login
lockout still mints, exactly as the login callers treat ``locked_until`` in
the past.
"""

import pytest

from src.core.auth._lazy import _get_auth_manager
from src.core.auth.exceptions import AccountLockedError

pytestmark = [pytest.mark.security, pytest.mark.auth]


def _manager():
    return _get_auth_manager().get_instance()


def _session_count(db, user_id):
    row = db.fetch_one(
        "SELECT COUNT(*) AS n FROM auth_sessions WHERE user_id = ?", (user_id,)
    )
    return int(row["n"])


def test_direct_mint_rejects_locked_owner(auth_manager, test_user, db):
    mgr = _manager()
    db.execute(
        "UPDATE auth_users SET account_locked = 1, locked_until = NULL WHERE id = ?",
        (test_user.id,),
    )
    before = _session_count(db, test_user.id)

    with pytest.raises(AccountLockedError, match="Account locked"):
        mgr._create_session(test_user.id, None, None, None)

    assert _session_count(db, test_user.id) == before


def test_direct_mint_rejects_future_lock(test_user, db):
    mgr = _manager()
    db.execute(
        "UPDATE auth_users SET account_locked = 1, locked_until = ? WHERE id = ?",
        (4102444800000, test_user.id),  # 2100-01-01 in ms: still locked
    )
    before = _session_count(db, test_user.id)

    with pytest.raises(AccountLockedError, match="Account locked"):
        mgr._create_session(test_user.id, None, None, None)

    assert _session_count(db, test_user.id) == before


def test_direct_mint_rejects_frozen_owner(test_user, db):
    mgr = _manager()
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?",
        (test_user.id,),
    )
    before = _session_count(db, test_user.id)

    with pytest.raises(AccountLockedError, match="scheduled for deletion"):
        mgr._create_session(test_user.id, None, None, None)

    assert _session_count(db, test_user.id) == before


def test_direct_mint_rejects_missing_owner(db):
    mgr = _manager()

    with pytest.raises(AccountLockedError, match="not active"):
        mgr._create_session(999999999, None, None, None)

    assert _session_count(db, 999999999) == 0


def test_direct_mint_allows_elapsed_lock(test_user, db):
    """An expired failed-login lockout keeps the login callers' semantics."""
    mgr = _manager()
    db.execute(
        "UPDATE auth_users SET account_locked = 1, locked_until = 1 WHERE id = ?",
        (test_user.id,),
    )

    session = mgr._create_session(test_user.id, None, None, None)

    assert session is not None
    assert session.token


def test_direct_mint_still_mints_for_active_owner(test_user, db):
    """Non-vacuity: a live owner's direct mint and verification are unaffected."""
    mgr = _manager()

    session = mgr._create_session(test_user.id, None, None, None)

    assert session.token
    assert mgr.verify_token(session.token).user_id == test_user.id
