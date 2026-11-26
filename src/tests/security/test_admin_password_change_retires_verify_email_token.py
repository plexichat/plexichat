"""An admin password change must retire outstanding email-verification tokens.

Admin accounts carry both an ``admin_users`` row and a main-app ``auth_users``
row; the admin-user creation route gives that auth row an email, so the
user-facing verification endpoint can mint a link for it. Changing the admin
password goes through ``_sync_password_to_auth_users``, which writes the new
hash and retires password-reset links but historically left the email-verify
link live. A link captured before the rotation could then flip ``email_verified``
on the account after the operator rotated its password. Password-reset links
are retired by that helper already; this pins the other single-use token type.
"""

import time
import uuid

import pytest

from src.core.admin.auth.password_mixin import PasswordMixin
from src.core.auth.tokens import create_email_token

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _make_admin(db, auth_manager, username):
    user = auth_manager.register(
        username=username, email=f"{username}@example.com", password="TestPass123!"
    )
    row = db.fetch_one("SELECT password_hash FROM auth_users WHERE id = ?", (user.id,))
    db.execute(
        "INSERT INTO admin_users "
        "(id, username, password_hash, email, created_at, must_setup_otp) "
        "VALUES (?, ?, ?, ?, 0, 0)",
        (user.id, username, row["password_hash"], f"{username}@example.com"),
    )
    # The main-app account still has an unconfirmed address on file.
    db.execute("UPDATE auth_users SET email_verified = 0 WHERE id = ?", (user.id,))
    return user.id


def _make_verify_token(db, user_id):
    token_id = int(uuid.uuid4().hex[:15], 16) or 1
    full_token, token_hash = create_email_token(token_id)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_email_tokens "
        "(id, user_id, token_hash, token_type, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (token_id, user_id, token_hash, "verify_email", now, now + 86400 * 1000),
    )
    return full_token


def test_admin_set_password_retires_outstanding_verify_email_token(db, auth_manager):
    uid = _make_admin(db, auth_manager, "admin_verify_link_probe")
    token = _make_verify_token(db, uid)
    token_id = int(token.split(".")[1])
    original = db.fetch_one(
        "SELECT password_hash FROM auth_users WHERE id = ?", (uid,)
    )["password_hash"]

    # Non-vacuous control: the verification link is live before the rotation.
    row = db.fetch_one("SELECT used FROM auth_email_tokens WHERE id = ?", (token_id,))
    assert row is not None and int(row["used"]) == 0
    assert (
        db.fetch_one("SELECT email_verified FROM auth_users WHERE id = ?", (uid,))[
            "email_verified"
        ]
        == 0
    )

    mixin = PasswordMixin()
    mixin._db = db
    ok, message = mixin.set_password(uid, "Str0ng!Passw0rd2026!XyZ")
    assert ok is True, message
    rotated = db.fetch_one(
        "SELECT password_hash FROM auth_users WHERE id = ?", (uid,)
    )["password_hash"]
    assert rotated != original, "the admin rotation must actually write a new hash"

    row = db.fetch_one("SELECT used FROM auth_email_tokens WHERE id = ?", (token_id,))
    assert row is not None and int(row["used"]) == 1, (
        "an admin password change must retire email-verification tokens minted "
        "for the same auth account"
    )
    assert auth_manager.verify_email(token) is False, (
        "a verification link captured before the rotation must no longer work"
    )
    assert (
        db.fetch_one("SELECT email_verified FROM auth_users WHERE id = ?", (uid,))[
            "email_verified"
        ]
        == 0
    ), "the stale link must not flip email_verified after the password change"
