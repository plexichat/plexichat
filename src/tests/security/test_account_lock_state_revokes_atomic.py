"""Account lock must commit its state write and credential revokes atomically.

``src.core.admin.users.lock_user`` is the ban/suspend primitive behind
``POST /admin/security/lock-user``. It revokes the target's OAuth grants,
authorization codes and bot tokens, writes ``account_locked = 1`` and then
calls ``auth_module.logout_all()`` to retire every auth session. SQLite runs
with ``isolation_level=None`` (each ``execute()`` commits immediately), so the
old back-to-back autocommit writes left a half-transition: a crash or a failed
session revoke after the lock write left a *locked* account whose pre-lock
bearer sessions still worked, and a mid-sequence failure left some grants dead
while the account stayed live. These tests inject a failure on the state write
and on the session revoke and require every revocation to roll back with it.
"""

import pytest

from src.core.admin import users as admin_users

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _Cursor:
    rowcount = 1


class _TxnDB:
    """DB double: writes persist only on commit; a txn failure discards them."""

    def __init__(self, fail_on=None):
        self.in_txn = False
        self._pending = []
        self.executed = []
        self.committed = False
        self.rolled_back = False
        self.fail_on = fail_on
        self.state = {
            "oauth_tokens": 0,
            "oauth_codes": 0,
            "bots": 0,
            "locked": 0,
            "sessions": 0,
        }

    def execute(self, sql, params=()):
        norm = " ".join(sql.split())
        self.executed.append((norm, self.in_txn))
        if self.fail_on and self.fail_on in norm:
            raise RuntimeError("injected failure: " + norm)
        if self.in_txn:
            self._pending.append((norm, tuple(params)))
            return _Cursor()
        self._apply(norm)  # legacy autocommit (pre-fix behaviour)
        return _Cursor()

    def begin_transaction(self):
        self.in_txn = True
        self._pending = []
        self.committed = False
        self.rolled_back = False

    def commit(self):
        for sql, _params in self._pending:
            self._apply(sql)
        self._pending = []
        self.in_txn = False
        self.committed = True

    def rollback(self):
        self._pending = []
        self.in_txn = False
        self.rolled_back = True

    def _apply(self, sql):
        if "app_oauth_tokens" in sql and "revoked = 1" in sql:
            self.state["oauth_tokens"] += 1
        elif "app_oauth_codes" in sql and "used = 1" in sql:
            self.state["oauth_codes"] += 1
        elif "auth_bots" in sql and "disabled = 1" in sql:
            self.state["bots"] += 1
        elif "auth_users" in sql and "account_locked = 1" in sql:
            self.state["locked"] += 1
        elif "auth_sessions" in sql and "revoked = 1" in sql:
            self.state["sessions"] += 1


class _AuthModule:
    """Auth module double: logout_all is one of the transition's DB writes."""

    def __init__(self, db):
        self.db = db
        self.calls = []

    def logout_all(self, user_id):
        self.calls.append(user_id)
        self.db.execute(
            "UPDATE auth_sessions SET revoked = 1 WHERE user_id = ?", (user_id,)
        )


@pytest.fixture(autouse=True)
def _no_cache_side_effects(monkeypatch):
    monkeypatch.setattr(
        "src.core.auth.privilege_cache.invalidate_privilege_caches",
        lambda: None,
    )


def test_all_lock_writes_share_one_transaction():
    db = _TxnDB()
    auth = _AuthModule(db)

    assert admin_users.lock_user(db, 42, 3600, auth) is True

    assert db.committed is True and db.rolled_back is False
    assert auth.calls == [42]
    # Every revocation and the state write ran inside the same transaction.
    assert db.executed, "no writes were issued"
    assert all(was_in_txn for _sql, was_in_txn in db.executed), db.executed
    assert db.state == {
        "oauth_tokens": 1,
        "oauth_codes": 1,
        "bots": 1,
        "locked": 1,
        "sessions": 1,
    }


def test_state_write_failure_rolls_back_all_revokes():
    db = _TxnDB(fail_on="UPDATE auth_users SET account_locked")
    auth = _AuthModule(db)

    with pytest.raises(RuntimeError):
        admin_users.lock_user(db, 42, 3600, auth)

    assert db.rolled_back is True and db.committed is False
    assert db.state == {
        "oauth_tokens": 0,
        "oauth_codes": 0,
        "bots": 0,
        "locked": 0,
        "sessions": 0,
    }, "a grant/code/bot revoke survived the failed lock write"


def test_session_revoke_failure_rolls_back_lock_and_grants():
    db = _TxnDB(fail_on="UPDATE auth_sessions SET revoked")
    auth = _AuthModule(db)

    with pytest.raises(RuntimeError):
        admin_users.lock_user(db, 42, 3600, auth)

    assert db.rolled_back is True and db.committed is False
    assert db.state == {
        "oauth_tokens": 0,
        "oauth_codes": 0,
        "bots": 0,
        "locked": 0,
        "sessions": 0,
    }, "lock/grant writes survived the failed session revoke"
