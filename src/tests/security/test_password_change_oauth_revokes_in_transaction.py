"""Password change: OAuth grants/codes must revoke in the SAME transaction.

``eefa88f68`` wrapped the hash write and the session / trusted-device /
reset-token revokes in one transaction, but left ``_revoke_oauth_tokens`` and
``_revoke_oauth_codes`` outside it as standalone autocommit writes.  SQLite
uses ``isolation_level=None`` (every ``execute()`` commits immediately), so
that split leaves two concrete gaps:

  * a failure in any later revoke rolls the password hash / sessions back but
    the OAuth grants and authorization codes stay dead -- a partial,
    inconsistent credential transition; and
  * a grant minted between the standalone OAuth revoke and the hash-write
    commit survives an otherwise successful password change, defeating the
    whole point of revoking OAuth credentials on a credential transition.

The tests inject a DB failure at each post-OAuth revoke and require the whole
transition (hash, sessions, OAuth grants AND codes) to roll back together.
They fail on the split-transaction implementation and pass only when the OAuth
revokes share the hash-write transaction.
"""

import time
import uuid
from unittest.mock import patch

import pytest

from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]

OLD = "OldPass123!Long"
NEW = "BrandNew456!Long"

# One entry per revocation statement that runs after the OAuth revokes in
# change_password(). The admin-session DELETE is the important one: it runs
# after both the auth_sessions UPDATE and the hash write.
_POST_OAUTH_REVOKES = [
    "UPDATE auth_sessions SET revoked = 1",
    "DELETE FROM admin_sessions",
    "UPDATE auth_devices SET trusted = 0",
    "WHERE user_id = ? AND token_type = 'reset_password' AND used = 0",
]


class _InjectedRevokeFailure(RuntimeError):
    """Stands in for a mid-sequence DB error on one revoke statement."""


def _register(db, auth_module, label="sec6oauthtxn"):
    unique = uuid.uuid4().hex[:10]
    username = f"{label}_{unique}"
    email = f"{username}@test.local"
    # Patch only the module-level helper used by registration, so the manager's
    # real ``self.crypto.hash_password`` is exercised by change_password itself.
    with patch.object(encryption, "hash_password", return_value="fake_hash_$sec6"):
        user = auth_module.register(username, email, OLD)
    return user


def _add_live_session(db, uid):
    now = 1_700_000_000_000
    db.execute(
        "INSERT INTO auth_sessions "
        "(id, user_id, token_hash, created_at, expires_at, last_activity, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, 0)",
        (uid + 700_000, uid, "sec6-stale-session", now, now + 3_600_000, now),
    )


def _add_live_oauth_credentials(db, uid):
    now = int(time.time() * 1000)
    aid = int(uuid.uuid4().hex[:14], 16) or 1
    tid, cid = aid + 1, aid + 2
    db.execute(
        "INSERT INTO app_applications "
        "(id, owner_id, name, client_secret_hash, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (aid, uid, "sec6-app", "client-secret", now, now),
    )
    db.execute(
        "INSERT INTO app_oauth_tokens "
        "(id, application_id, user_id, access_token_hash, scopes, expires_at, created_at, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
        (tid, aid, uid, "sec6-oauth-access-hash", "[]", now + 3_600_000, now),
    )
    db.execute(
        "INSERT INTO app_oauth_codes "
        "(id, application_id, user_id, code_hash, redirect_uri, scopes, expires_at, created_at, used) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)",
        (
            cid,
            aid,
            uid,
            "sec6-oauth-code-hash",
            "https://client.test/cb",
            "[]",
            now + 3_600_000,
            now,
        ),
    )
    return tid, cid


def _hash(db, uid):
    return db.fetch_one("SELECT password_hash FROM auth_users WHERE id = ?", (uid,))[
        "password_hash"
    ]


@pytest.mark.parametrize("needle", _POST_OAUTH_REVOKES)
def test_later_revoke_failure_rolls_back_oauth_too(
    db, auth_manager, monkeypatch, needle
):
    user = _register(db, auth_manager)
    uid = user.id
    _add_live_session(db, uid)
    tid, cid = _add_live_oauth_credentials(db, uid)
    before_hash = _hash(db, uid)

    real_execute = db.execute
    state = {"armed": True, "fired": []}

    def execute(sql, params=()):
        if state["armed"] and needle in sql:
            state["fired"].append(sql)
            raise _InjectedRevokeFailure(f"injected failure on: {needle}")
        return real_execute(sql, params)

    monkeypatch.setattr(db, "execute", execute)
    with pytest.raises(_InjectedRevokeFailure):
        auth_manager.change_password(uid, OLD, NEW)
    state["armed"] = False
    assert state["fired"], f"injection point {needle!r} was never reached"

    assert _hash(db, uid) == before_hash, "password hash survived a failed revoke"
    assert auth_manager.verify_user_password(uid, OLD) is True
    assert auth_manager.verify_user_password(uid, NEW) is False
    session = db.fetch_one(
        "SELECT revoked FROM auth_sessions WHERE user_id = ?", (uid,)
    )
    assert session["revoked"] == 0, "earlier session revoke was not rolled back"
    token = db.fetch_one("SELECT revoked FROM app_oauth_tokens WHERE id = ?", (tid,))
    assert token["revoked"] == 0, "OAuth grant was revoked outside the rolled-back txn"
    code = db.fetch_one("SELECT used FROM app_oauth_codes WHERE id = ?", (cid,))
    assert code["used"] == 0, (
        "authorization code was consumed outside the rolled-back txn"
    )


def test_oauth_revoke_failure_aborts_without_partial_state(
    db, auth_manager, monkeypatch
):
    """A failed OAuth revoke itself must still abort the whole change."""
    user = _register(db, auth_manager)
    uid = user.id
    _add_live_session(db, uid)
    tid, cid = _add_live_oauth_credentials(db, uid)
    before_hash = _hash(db, uid)

    real_execute = db.execute
    state = {"armed": True, "fired": []}

    def execute(sql, params=()):
        if state["armed"] and "UPDATE app_oauth_tokens SET revoked = 1" in sql:
            state["fired"].append(sql)
            raise _InjectedRevokeFailure("injected OAuth revoke failure")
        return real_execute(sql, params)

    monkeypatch.setattr(db, "execute", execute)
    with pytest.raises(_InjectedRevokeFailure):
        auth_manager.change_password(uid, OLD, NEW)
    state["armed"] = False
    assert state["fired"], "OAuth revoke injection never fired"

    assert _hash(db, uid) == before_hash
    assert auth_manager.verify_user_password(uid, NEW) is False
    assert (
        db.fetch_one("SELECT revoked FROM auth_sessions WHERE user_id = ?", (uid,))[
            "revoked"
        ]
        == 0
    )
    assert (
        db.fetch_one("SELECT revoked FROM app_oauth_tokens WHERE id = ?", (tid,))[
            "revoked"
        ]
        == 0
    )
    assert (
        db.fetch_one("SELECT used FROM app_oauth_codes WHERE id = ?", (cid,))["used"]
        == 0
    )


def test_success_still_revokes_oauth_and_password(db, auth_manager):
    """Control: the success path still rotates the hash and revokes everything."""
    user = _register(db, auth_manager)
    uid = user.id
    _add_live_session(db, uid)
    tid, cid = _add_live_oauth_credentials(db, uid)
    before_hash = _hash(db, uid)

    assert auth_manager.change_password(uid, OLD, NEW) is True

    assert _hash(db, uid) != before_hash
    assert auth_manager.verify_user_password(uid, OLD) is False
    assert auth_manager.verify_user_password(uid, NEW) is True
    assert (
        db.fetch_one("SELECT revoked FROM auth_sessions WHERE user_id = ?", (uid,))[
            "revoked"
        ]
        == 1
    )
    assert (
        db.fetch_one("SELECT revoked FROM app_oauth_tokens WHERE id = ?", (tid,))[
            "revoked"
        ]
        == 1
    )
    assert (
        db.fetch_one("SELECT used FROM app_oauth_codes WHERE id = ?", (cid,))["used"]
        == 1
    )
