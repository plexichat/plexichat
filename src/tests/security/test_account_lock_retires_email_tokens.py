"""A ban/suspend must retire outstanding password-reset and verify-email links.

``src.core.admin.users.lock_user`` is the ban/suspend primitive behind
``POST /admin/security/lock-user``. It is a full account-disable revocation:
it consumes OAuth grants and authorization codes, disables bot credentials and
revokes every auth session. The single-use email tokens in
``auth_email_tokens`` were left live: ``reset_password()`` and ``verify_email()``
validate only the token row and never re-check ``account_locked``, so a link
captured before the ban can still rewrite the password or flip ``email_verified``
afterwards -- including after a timed lock expires. Pin both token types to the
disable transition, inside the same transaction as the state write.
"""

import time
import uuid

import pytest

from src.core.admin.users import lock_user
from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.tokens import create_email_token

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _make_token(db, user_id, token_type, ttl_ms):
    token_id = int(uuid.uuid4().hex[:15], 16) or 1
    full_token, token_hash = create_email_token(token_id)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_email_tokens "
        "(id, user_id, token_hash, token_type, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (token_id, user_id, token_hash, token_type, now, now + ttl_ms),
    )
    return full_token, token_id


def test_lock_retires_outstanding_reset_and_verify_email_tokens(db, auth_manager):
    user = auth_manager.register(
        username="lock_email_probe",
        email="lock_email_probe@example.com",
        password="TestPass123!",
    )
    uid = user.id
    # An unconfirmed address makes the verify link meaningful and lets us
    # assert it was not flipped after the ban.
    db.execute("UPDATE auth_users SET email_verified = 0 WHERE id = ?", (uid,))

    reset_token, reset_id = _make_token(db, uid, "reset_password", 3600 * 1000)
    verify_token, verify_id = _make_token(db, uid, "verify_email", 86400 * 1000)

    # Non-vacuous controls: both single-use links are live before the ban.
    for tid in (reset_id, verify_id):
        row = db.fetch_one("SELECT used FROM auth_email_tokens WHERE id = ?", (tid,))
        assert row is not None and int(row["used"]) == 0
    assert (
        int(
            db.fetch_one("SELECT email_verified FROM auth_users WHERE id = ?", (uid,))[
                "email_verified"
            ]
        )
        == 0
    )

    # The ban is a credential revocation and must actually disable the account.
    assert lock_user(db, uid, 3600, auth_manager) is True
    assert (
        int(
            db.fetch_one("SELECT account_locked FROM auth_users WHERE id = ?", (uid,))[
                "account_locked"
            ]
        )
        == 1
    )

    # Both single-use token types are consumed by the disable.
    for tid in (reset_id, verify_id):
        row = db.fetch_one("SELECT used FROM auth_email_tokens WHERE id = ?", (tid,))
        assert row is not None and int(row["used"]) == 1, (
            "account lock must retire outstanding reset/verify links"
        )

    # Neither link can be redeemed after the ban.
    with pytest.raises(TokenInvalidError):
        auth_manager.reset_password(reset_token, "An0ther!Pass2026")
    assert auth_manager.verify_email(verify_token) is False
    assert (
        int(
            db.fetch_one("SELECT email_verified FROM auth_users WHERE id = ?", (uid,))[
                "email_verified"
            ]
        )
        == 0
    ), "the stale verify link must not flip email_verified after the ban"
