"""An email change must retire the other single-use credentials of that user.

``ProfileMixin.update_user`` already treats an address change as a credential
transition: in one transaction it consumes reset / verification links, revokes
sessions, invalidates trusted devices and deletes OAuth account links. The
outstanding 2FA login challenges, authorized-app grants and authorization codes
minted under the old recovery address were left live. ``complete_2fa`` and the
OAuth verifiers re-check account lock / deletion state but never the address or
password that authorised the credential, so one captured before the switch
keeps acting as the user (or mints a fresh grant) afterwards. Pin the
email-change path to the same retirement invariant the password-change and
admin-rotation paths already enforce.
"""

import time
import uuid

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _register(auth_manager, label):
    username = f"{label}_{uuid.uuid4().hex[:8]}"
    return auth_manager.register(username, f"{username}@example.com", "TestPass123!")


def _seed_challenge(db, uid):
    cid = int(uuid.uuid4().hex[:15], 16) or 1
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_2fa_challenges "
        "(id, user_id, token_hash, created_at, expires_at, used) "
        "VALUES (?, ?, ?, ?, ?, 0)",
        (cid, uid, "z47-challenge-hash", now, now + 600_000),
    )
    return cid


def _seed_app(db, uid):
    now = int(time.time() * 1000)
    aid = int(uuid.uuid4().hex[:14], 16) or 1
    db.execute(
        "INSERT INTO app_applications "
        "(id, owner_id, name, client_secret_hash, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (aid, uid, "sec-z47-app", "client-secret", now, now),
    )
    db.execute(
        "INSERT INTO app_oauth_tokens "
        "(application_id, user_id, access_token_hash, refresh_token_hash, scopes, "
        "expires_at, created_at, revoked) "
        "VALUES (?, ?, ?, ?, '[]', ?, ?, 0)",
        (aid, uid, "z47-access-hash", "z47-refresh-hash", now + 3_600_000, now),
    )
    db.execute(
        "INSERT INTO app_oauth_codes "
        "(application_id, user_id, code_hash, redirect_uri, scopes, expires_at, "
        "created_at, used) "
        "VALUES (?, ?, ?, 'https://client.example/cb', '[]', ?, ?, 0)",
        (aid, uid, "z47-code-hash", now + 3_600_000, now),
    )


def _flag(db, table, col, where_col, where_val):
    row = db.fetch_one(
        f"SELECT {col} AS v FROM {table} WHERE {where_col} = ?", (where_val,)
    )
    assert row is not None
    return int(row["v"])


def _new_email():
    return f"moved_{uuid.uuid4().hex[:8]}@example.com"


def test_email_change_retires_2fa_challenge(db, auth_manager):
    user = _register(auth_manager, "z47_email2fa")
    cid = _seed_challenge(db, user.id)
    assert _flag(db, "auth_2fa_challenges", "used", "id", cid) == 0  # live before

    auth_manager.update_user(user.id, email=_new_email())

    assert _flag(db, "auth_2fa_challenges", "used", "id", cid) == 1, (
        "email change must retire an outstanding 2FA challenge"
    )


def test_email_change_retires_oauth_grants_and_codes(db, auth_manager):
    user = _register(auth_manager, "z47_emailoauth")
    _seed_app(db, user.id)
    assert (
        _flag(db, "app_oauth_tokens", "revoked", "access_token_hash", "z47-access-hash")
        == 0
    )
    assert _flag(db, "app_oauth_codes", "used", "code_hash", "z47-code-hash") == 0

    auth_manager.update_user(user.id, email=_new_email())

    assert (
        _flag(db, "app_oauth_tokens", "revoked", "access_token_hash", "z47-access-hash")
        == 1
    ), "email change must revoke authorized-app grants"
    assert _flag(db, "app_oauth_codes", "used", "code_hash", "z47-code-hash") == 1, (
        "email change must consume outstanding authorization codes"
    )


def test_email_change_controls(db, auth_manager):
    """Unchanged-address profile edits must not retire live credentials."""
    user = _register(auth_manager, "z47_control")
    cid = _seed_challenge(db, user.id)
    auth_manager.update_user(user.id, email=user.email)
    assert _flag(db, "auth_2fa_challenges", "used", "id", cid) == 0
