"""Email-verification links must re-check the ISSUER's live account state.

``POST /auth/verify-email`` is an anonymous route: the token in the request is
the sole credential. ``RegistrationMixin.verify_email`` checked the token
family, hash, type, bounded expiry and single-use flag, but never re-read the
issuer's LIVE account state. The account-deletion freeze writes
``deletion_status = 'frozen'`` straight into ``auth_users`` without retiring
``auth_email_tokens`` (unlike the admin lock path), so a link minted while the
issuer was active kept flipping ``email_verified`` on a frozen account. These
regressions pin that resolving the credential re-runs the issuer-state gate and
fails closed on a locked / frozen issuer, while a genuinely active issuer keeps
the fast path.
"""

import time
import uuid

import pytest

from src.core.auth.tokens import create_email_token

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _unverified_user(db, auth_manager, label):
    suffix = uuid.uuid4().hex[:8]
    user = auth_manager.register(
        username=f"{label}_{suffix}",
        email=f"{label}_{suffix}@example.com",
        password="TestPass123!",
    )
    db.execute("UPDATE auth_users SET email_verified = 0 WHERE id = ?", (user.id,))
    return user


def _fresh_verify_link(db, user_id):
    token_id = int(uuid.uuid4().hex[:15], 16) or 1
    token, token_hash = create_email_token(token_id)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_email_tokens "
        "(id, user_id, token_hash, token_type, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (token_id, user_id, token_hash, "verify_email", now, now + 86400 * 1000),
    )
    return token_id, token


def _assert_denied(db, user_id, token_id, token, auth_manager):
    assert auth_manager.verify_email(token) is False
    assert (
        int(
            db.fetch_one(
                "SELECT email_verified FROM auth_users WHERE id = ?", (user_id,)
            )["email_verified"]
        )
        == 0
    )
    assert (
        int(
            db.fetch_one(
                "SELECT used FROM auth_email_tokens WHERE id = ?", (token_id,)
            )["used"]
        )
        == 0
    )


def test_locked_issuer_denies_email_verification(db, auth_manager):
    user = _unverified_user(db, auth_manager, "vlock")
    token_id, token = _fresh_verify_link(db, user.id)
    # Models an account-status write that does not retire auth_email_tokens
    # (the deletion-freeze path is a real such writer).
    db.execute("UPDATE auth_users SET account_locked = 1 WHERE id = ?", (user.id,))
    _assert_denied(db, user.id, token_id, token, auth_manager)


def test_frozen_issuer_denies_email_verification(db, auth_manager):
    user = _unverified_user(db, auth_manager, "vfreeze")
    token_id, token = _fresh_verify_link(db, user.id)
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?", (user.id,)
    )
    _assert_denied(db, user.id, token_id, token, auth_manager)


def test_active_issuer_still_verifies_email(db, auth_manager):
    # Non-vacuity: the fail-closed gate must not deny a genuinely live issuer.
    user = _unverified_user(db, auth_manager, "vactive")
    token_id, token = _fresh_verify_link(db, user.id)
    assert auth_manager.verify_email(token) is True
    assert (
        int(
            db.fetch_one(
                "SELECT used FROM auth_email_tokens WHERE id = ?", (token_id,)
            )["used"]
        )
        == 1
    )
