"""Reaper rollback-protection re-freeze must commit freeze + session revoke atomically.

``AccountReaper.perform_rollback_protection_check`` re-applies a freeze to a
"zombie" account found active in the DB but scheduled in the external audit log,
then calls ``self._auth.logout_all`` to retire every auth session. SQLite runs
with isolation_level=None (each execute() commits immediately), so the old
back-to-back autocommit writes left a half-transition: a crash or a failed
session revoke after the freeze left a *frozen* account whose pre-freeze bearer
sessions still had full access. These tests inject failures on the freeze write
and on the session revoke and require every write to roll back with it.
"""

import pytest

from src.core.auth.reaper import AccountReaper

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _Cursor:
    rowcount = 1


class _TxnDB:
    """DB double: writes persist only on commit; a failure discards them."""

    def __init__(self, fail_on=None):
        self.in_txn = False
        self._pending = []
        self.executed = []
        self.committed = False
        self.rolled_back = False
        self.fail_on = fail_on
        self.state = {"frozen": 0, "sessions": 0}

    def fetch_one(self, sql, params=()):
        return {"deletion_status": "active"}

    def execute(self, sql, params=()):
        norm = " ".join(sql.split())
        self.executed.append((norm, self.in_txn))
        if self.fail_on and self.fail_on in norm:
            raise RuntimeError("injected failure: " + norm)
        if self.in_txn:
            self._pending.append((norm, tuple(params)))
            return _Cursor()
        self._apply(norm)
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
        if "deletion_status = 'frozen'" in sql:
            self.state["frozen"] += 1
        elif "auth_sessions SET revoked = 1" in sql:
            self.state["sessions"] += 1


class _Auth:
    """Auth-module double; logout_all is one of the transition's DB writes."""

    def __init__(self, db):
        self.db = db
        self.calls = []

    def logout_all(self, user_id):
        self.calls.append(user_id)
        self.db.execute(
            "UPDATE auth_sessions SET revoked = 1 WHERE user_id = ?", (user_id,)
        )
        return 1


class _Log:
    def get_scheduled_deletions(self):
        return {
            42: {
                "timestamp": 1_700_000_000,
                "metadata": {"deletion_at": 1_700_000_000_000},
            }
        }


def _reaper(db, auth):
    r = AccountReaper(db, auth)
    r._log = _Log()
    r._config = {"grace_period_days": 30}
    return r


def test_refreeze_writes_share_one_transaction():
    db = _TxnDB()
    auth = _Auth(db)

    _reaper(db, auth).perform_rollback_protection_check()

    assert db.committed is True and db.rolled_back is False
    assert auth.calls == [42]
    assert db.executed, "no writes were issued"
    assert all(was_in_txn for _sql, was_in_txn in db.executed), db.executed
    assert db.state == {"frozen": 1, "sessions": 1}


def test_freeze_write_failure_rolls_back_session_revoke():
    db = _TxnDB(fail_on="UPDATE auth_users SET deletion_status")
    auth = _Auth(db)

    _reaper(db, auth).perform_rollback_protection_check()

    assert db.rolled_back is True and db.committed is False
    assert auth.calls == [], "session revoke ran despite the failed freeze"
    assert db.state == {"frozen": 0, "sessions": 0}


def test_session_revoke_failure_rolls_back_freeze():
    db = _TxnDB(fail_on="UPDATE auth_sessions SET revoked")
    auth = _Auth(db)

    _reaper(db, auth).perform_rollback_protection_check()

    assert db.rolled_back is True and db.committed is False
    assert auth.calls == [42]
    assert db.state == {"frozen": 0, "sessions": 0}
