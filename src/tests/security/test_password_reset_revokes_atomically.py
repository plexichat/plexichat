"""Password reset must be atomic across the hash write and every revoke.

SQLite runs with ``isolation_level=None``: each ``execute()`` commits on its
own. ``reset_password`` used to burn the single-use token, rotate the password
hash, then revoke sessions / admin sessions / trusted devices as separate
autocommitted writes. A failure in any later revoke therefore left the new
password in place while stale bearer credentials kept working -- and the
reset token spent, so a retry could not finish the transition.

These tests inject a failure at each post-hash statement and assert the whole
transition rolled back. A control test confirms the success path still commits
everything.
"""

import time
import uuid
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.tokens import create_email_token
from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]

OLD = "TestPass123!"
NEW = "BrandNewPass456!"


class _InjectedRevokeFailure(RuntimeError):
    """Stands in for a mid-sequence DB error on one revoke statement."""


def _make_reset_token(db, auth_manager, label="resetatomic"):
    unique = uuid.uuid4().hex[:10]
    username = f"{label}_{unique}"
    email = f"{label}_{unique}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(username, email, OLD)
    token_id = int(uuid.uuid4().hex[:15], 16) or 1
    full_token, token_hash = create_email_token(token_id)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_email_tokens "
        "(id, user_id, token_hash, token_type, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (token_id, user.id, token_hash, "reset_password", now, now + 3600 * 1000),
    )
    return user, full_token, token_id


def _hash(db, uid):
    return db.fetch_one(
        "SELECT password_hash FROM auth_users WHERE id = ?", (uid,)
    )["password_hash"]


def _add_live_session(db, uid):
    now = 1_700_000_000_000
    db.execute(
        "INSERT INTO auth_sessions "
        "(id, user_id, token_hash, created_at, expires_at, last_activity, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, 0)",
        (uid + 700_000, uid, "stale-session-fingerprint", now, now + 3_600_000, now),
    )


# One entry per write that follows the password-hash write in reset_password.
_POST_HASH_WRITES = [
    "UPDATE auth_users SET password_hash",
    "UPDATE auth_sessions SET revoked = 1",
    "DELETE FROM admin_sessions",
    "UPDATE auth_devices SET trusted = 0",
]


@pytest.mark.parametrize("needle", _POST_HASH_WRITES)
def test_revoke_failure_rolls_back_password_reset(db, auth_manager, needle):
    user, token, token_id = _make_reset_token(db, auth_manager)
    uid = user.id
    _add_live_session(db, uid)
    before_hash = _hash(db, uid)

    real_execute = db.execute
    state = {"armed": True, "fired": []}

    def execute(sql, params=()):
        if state["armed"] and needle in sql:
            state["fired"].append(sql)
            raise _InjectedRevokeFailure(f"injected failure on: {needle}")
        return real_execute(sql, params)

    with patch.object(db, "execute", execute):
        with pytest.raises(_InjectedRevokeFailure):
            auth_manager.reset_password(token, NEW)

    state["armed"] = False
    assert state["fired"], f"injection point {needle!r} was never reached"

    # Nothing from the transition landed: password unchanged, old credential
    # still works, session still live, and the token is still unspent so a
    # retry can finish the reset instead of leaving a half-reset account.
    assert _hash(db, uid) == before_hash, "password hash survived a failed revoke"
    assert auth_manager.verify_user_password(uid, OLD) is True
    assert auth_manager.verify_user_password(uid, NEW) is False
    session = db.fetch_one(
        "SELECT revoked FROM auth_sessions WHERE user_id = ?", (uid,)
    )
    assert session["revoked"] == 0, "an earlier session revoke was not rolled back"
    tok = db.fetch_one(
        "SELECT used FROM auth_email_tokens WHERE id = ?", (token_id,)
    )
    assert tok["used"] == 0, "single-use token was burned by a failed reset"


def test_control_successful_reset_commits_hash_and_revokes(db, auth_manager):
    user, token, token_id = _make_reset_token(db, auth_manager, "resetatomicok")
    uid = user.id
    _add_live_session(db, uid)
    before_hash = _hash(db, uid)

    assert auth_manager.reset_password(token, NEW) is True

    assert _hash(db, uid) != before_hash
    assert auth_manager.verify_user_password(uid, OLD) is False
    assert auth_manager.verify_user_password(uid, NEW) is True
    session = db.fetch_one(
        "SELECT revoked FROM auth_sessions WHERE user_id = ?", (uid,)
    )
    assert session["revoked"] == 1
    tok = db.fetch_one(
        "SELECT used FROM auth_email_tokens WHERE id = ?", (token_id,)
    )
    assert tok["used"] == 1
    with pytest.raises(TokenInvalidError):
        auth_manager.reset_password(token, "AnotherPass789!")
