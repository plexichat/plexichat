"""An admin password rotation must retire authorized-app grants and codes.

Admin accounts carry both an ``admin_users`` row and a main-app ``auth_users``
row (linked by username). ``_sync_password_to_auth_users`` writes the rotated
hash into that auth row and revokes its sessions and outstanding email tokens,
but left the account's OAuth state live. Grants and authorization codes minted
under the old credential validate only their own row (hash/revoked/expiry) and
never re-check the password, so a party holding one keeps acting as the user
after the rotation. The user-facing password change/reset paths already retire
both; this pins the admin path to the same invariant.
"""

import time
import uuid

import pytest

from src.core.admin.auth.password_mixin import PasswordMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _make_admin(db, auth_manager, username):
    user = auth_manager.register(username, f"{username}@example.com", "TestPass123!")
    row = db.fetch_one("SELECT password_hash FROM auth_users WHERE id = ?", (user.id,))
    db.execute(
        "INSERT INTO admin_users "
        "(id, username, password_hash, email, created_at, must_setup_otp) "
        "VALUES (?, ?, ?, ?, 0, 0)",
        (user.id, username, row["password_hash"], f"{username}@example.com"),
    )
    return user.id


def _seed_app(db, uid):
    now = int(time.time() * 1000)
    aid = int(uuid.uuid4().hex[:14], 16) or 1
    db.execute(
        "INSERT INTO app_applications "
        "(id, owner_id, name, client_secret_hash, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (aid, uid, "sec-z31-app", "client-secret", now, now),
    )
    db.execute(
        "INSERT INTO app_oauth_tokens "
        "(application_id, user_id, access_token_hash, refresh_token_hash, scopes, expires_at, created_at, revoked) "
        "VALUES (?, ?, ?, ?, '[]', ?, ?, 0)",
        (aid, uid, "sec-z31-access-hash", "sec-z31-refresh-hash", now + 3_600_000, now),
    )
    db.execute(
        "INSERT INTO app_oauth_codes "
        "(application_id, user_id, code_hash, redirect_uri, scopes, expires_at, created_at, used) "
        "VALUES (?, ?, ?, 'https://client.example/cb', '[]', ?, ?, 0)",
        (aid, uid, "sec-z31-code-hash", now + 3_600_000, now),
    )


def _grant_revoked(db):
    row = db.fetch_one(
        "SELECT revoked FROM app_oauth_tokens WHERE access_token_hash = ?",
        ("sec-z31-access-hash",),
    )
    assert row is not None
    return int(row["revoked"])


def _code_used(db):
    row = db.fetch_one(
        "SELECT used FROM app_oauth_codes WHERE code_hash = ?",
        ("sec-z31-code-hash",),
    )
    assert row is not None
    return int(row["used"])


def test_admin_set_password_retires_oauth_grants_and_codes(db, auth_manager):
    uid = _make_admin(db, auth_manager, "admin_oauth_rotation_probe")
    _seed_app(db, uid)
    # Non-vacuous controls: both credentials are live before the rotation.
    assert _grant_revoked(db) == 0
    assert _code_used(db) == 0

    mixin = PasswordMixin()
    mixin._db = db
    ok, message = mixin.set_password(uid, "Str0ng!Passw0rd2026!XyZ")
    assert ok is True, message

    assert _grant_revoked(db) == 1, (
        "admin password rotation must revoke authorized-app grants"
    )
    assert _code_used(db) == 1, (
        "admin password rotation must consume outstanding authorization codes"
    )
