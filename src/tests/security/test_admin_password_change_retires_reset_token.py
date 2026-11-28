"""An admin password change must retire outstanding password-reset links.

Admin accounts carry both an ``admin_users`` row and a main-app
``auth_users`` row; the admin-user creation route gives that auth row an
email, so the user-facing reset endpoint can mint a link for it. Changing
the admin password goes through ``_sync_password_to_auth_users``, which
writes the new hash and revokes sessions but historically left the reset
link live. A link captured before the rotation could then overwrite the
operator-set password. Every other credential-change path already retires
these links; this pins the admin path too.
"""

import time
import uuid

import pytest

from src.core.admin.auth.password_mixin import PasswordMixin
from src.core.auth.exceptions import TokenInvalidError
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
    return user.id


def _make_reset_token(db, user_id):
    token_id = int(uuid.uuid4().hex[:15], 16) or 1
    full_token, token_hash = create_email_token(token_id)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_email_tokens "
        "(id, user_id, token_hash, token_type, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (token_id, user_id, token_hash, "reset_password", now, now + 3600 * 1000),
    )
    return full_token


def test_admin_set_password_retires_outstanding_reset_token(db, auth_manager):
    uid = _make_admin(db, auth_manager, "admin_reset_link_probe")
    token = _make_reset_token(db, uid)
    token_id = int(token.split(".")[1])
    original = db.fetch_one(
        "SELECT password_hash FROM auth_users WHERE id = ?", (uid,)
    )["password_hash"]

    # Non-vacuous control: the link is live before the credential rotation.
    row = db.fetch_one("SELECT used FROM auth_email_tokens WHERE id = ?", (token_id,))
    assert row is not None and int(row["used"]) == 0

    mixin = PasswordMixin()
    mixin._db = db
    ok, message = mixin.set_password(uid, "Str0ng!Passw0rd2026!XyZ")
    assert ok is True, message
    rotated = db.fetch_one("SELECT password_hash FROM auth_users WHERE id = ?", (uid,))[
        "password_hash"
    ]
    assert rotated != original, "the admin rotation must actually write a new hash"

    row = db.fetch_one("SELECT used FROM auth_email_tokens WHERE id = ?", (token_id,))
    assert row is not None and int(row["used"]) == 1, (
        "an admin password change must retire reset links minted for the same auth account"
    )
    with pytest.raises(TokenInvalidError):
        auth_manager.reset_password(token, "An0ther!Pass2026")
