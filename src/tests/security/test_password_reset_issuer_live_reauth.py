"""Password-reset links must re-check the ISSUER's live account state.

``POST /auth/reset-password`` is an anonymous route: the token in the request
is the sole credential. ``PasswordMixin.reset_password`` checked the token
family, hash, type, bounded expiry and single-use flag, but never re-read the
issuer's LIVE account state. The admin lock path retires outstanding reset
tokens, but the account-deletion freeze writes ``deletion_status = 'frozen'``
straight into ``auth_users`` without retiring ``auth_email_tokens``, so a link
minted while the issuer was active kept rewriting the password on a frozen
account. These regressions pin that resolving the credential re-runs the
issuer-state gate and fails closed on a locked / frozen issuer, while a
genuinely active issuer keeps the fast path.
"""

import time
import uuid

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.tokens import create_email_token

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _user_and_reset_link(db, auth_manager, label):
    suffix = uuid.uuid4().hex[:10]
    user = auth_manager.register(
        username=f"{label}_{suffix}",
        email=f"{label}_{suffix}@example.com",
        password="TestPass123!",
    )
    current_hash = db.fetch_one(
        "SELECT password_hash FROM auth_users WHERE id = ?", (user.id,)
    )["password_hash"]
    token_id = int(uuid.uuid4().hex[:15], 16) or 1
    token, token_hash = create_email_token(token_id)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_email_tokens "
        "(id, user_id, token_hash, token_type, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (token_id, user.id, token_hash, "reset_password", now, now + 3600 * 1000),
    )
    return user, token_id, token, current_hash


def _assert_denied(db, user, token_id, token, auth_manager, current_hash):
    with pytest.raises(TokenInvalidError):
        auth_manager.reset_password(token, "BrandNewPass123!")
    assert (
        db.fetch_one("SELECT password_hash FROM auth_users WHERE id = ?", (user.id,))[
            "password_hash"
        ]
        == current_hash
    )
    assert (
        int(
            db.fetch_one(
                "SELECT used FROM auth_email_tokens WHERE id = ?", (token_id,)
            )["used"]
        )
        == 0
    )


def test_locked_issuer_denies_password_reset(db, auth_manager):
    user, token_id, token, current_hash = _user_and_reset_link(
        db, auth_manager, "resetlock"
    )
    # Models an account-status write that does not retire auth_email_tokens
    # (the deletion-freeze path is a real such writer).
    db.execute("UPDATE auth_users SET account_locked = 1 WHERE id = ?", (user.id,))
    _assert_denied(db, user, token_id, token, auth_manager, current_hash)


def test_frozen_issuer_denies_password_reset(db, auth_manager):
    user, token_id, token, current_hash = _user_and_reset_link(
        db, auth_manager, "resetfreeze"
    )
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?", (user.id,)
    )
    _assert_denied(db, user, token_id, token, auth_manager, current_hash)


def test_active_issuer_still_resets_password(db, auth_manager):
    # Non-vacuity: the fail-closed gate must not deny a genuinely live issuer.
    user, token_id, token, current_hash = _user_and_reset_link(
        db, auth_manager, "resetactive"
    )
    assert auth_manager.reset_password(token, "BrandNewPass123!") is True
    assert (
        int(
            db.fetch_one(
                "SELECT used FROM auth_email_tokens WHERE id = ?", (token_id,)
            )["used"]
        )
        == 1
    )
