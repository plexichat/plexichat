"""A password change must be atomic across the hash write and every revoke.

SQLite runs with ``isolation_level=None``: each ``execute()`` commits on its
own.  Without an explicit transaction, a failure in any revoke that follows
the password-hash write leaves the credential rotated while a bearer session
is still live.  Admin sessions are validated only by token hash/expiry and
auth sessions by hash/revoked/expiry -- neither re-checks the password -- so a
stale session keeps working after such a partial failure.  Invalidating the
``token_verify`` cache does not help: the next verification simply re-reads
the still-live row.

These tests fail the *old* implementation (hash write already committed when
the injected revoke failure lands) and pass only when the whole transition is
rolled back.
"""

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]

OLD = "TestPass123!"
NEW = "NewSecure456!"

# One entry per statement that follows the hash write in change_password().
# The admin-session DELETE is the important one: it runs after the
# auth_sessions UPDATE, so a rollback must also undo that earlier revoke.
_POST_HASH_REVOKES = [
    "UPDATE auth_sessions SET revoked = 1",
    "DELETE FROM admin_sessions",
    "WHERE user_id = ? AND token_type = 'reset_password' AND used = 0",
]


class _InjectedRevokeFailure(RuntimeError):
    """Stands in for a mid-sequence DB error on one revoke statement."""


def _hash(db, uid):
    row = db.fetch_one("SELECT password_hash FROM auth_users WHERE id = ?", (uid,))
    return row["password_hash"]


def _add_live_session(db, uid):
    now = 1_700_000_000_000
    db.execute(
        "INSERT INTO auth_sessions "
        "(id, user_id, token_hash, created_at, expires_at, last_activity, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, 0)",
        (uid + 700_000, uid, "stale-session-fingerprint", now, now + 3_600_000, now),
    )


@pytest.mark.parametrize("needle", _POST_HASH_REVOKES)
def test_revoke_failure_rolls_back_password_change(
    db, auth_manager, monkeypatch, needle
):
    user = auth_manager.register(
        username="atomic_pwchange", email="atomic_pwchange@example.com", password=OLD
    )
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

    monkeypatch.setattr(db, "execute", execute)

    with pytest.raises(_InjectedRevokeFailure):
        auth_manager.change_password(uid, OLD, NEW)

    state["armed"] = False
    # Non-vacuity: the injected error really fired at the intended statement.
    assert state["fired"], f"injection point {needle!r} was never reached"

    # No partial state: the hash write and every revoke in the transaction are
    # gone.  The old credential still works, the new one never landed, and the
    # session the failed sequence tried to revoke is still exactly as it was.
    assert _hash(db, uid) == before_hash, "password hash survived a failed revoke"
    assert auth_manager.verify_user_password(uid, OLD) is True
    assert auth_manager.verify_user_password(uid, NEW) is False
    row = db.fetch_one(
        "SELECT revoked FROM auth_sessions WHERE user_id = ?", (uid,)
    )
    assert row["revoked"] == 0, "an earlier revoke was not rolled back"


def test_control_successful_change_commits_hash_and_revokes(db, auth_manager):
    """The success path still rotates the hash and revokes every session."""
    user = auth_manager.register(
        username="atomic_pwchange_ok", email="atomic_pwchange_ok@example.com", password=OLD
    )
    uid = user.id
    _add_live_session(db, uid)
    before_hash = _hash(db, uid)

    assert auth_manager.change_password(uid, OLD, NEW) is True

    assert _hash(db, uid) != before_hash
    assert auth_manager.verify_user_password(uid, OLD) is False
    assert auth_manager.verify_user_password(uid, NEW) is True
    row = db.fetch_one(
        "SELECT revoked FROM auth_sessions WHERE user_id = ?", (uid,)
    )
    assert row["revoked"] == 1
