"""Force-password-change must revoke admin sessions atomically with the flag.

Regression: the service helper ``force_password_change_target`` committed the
``force_password_change = 1`` UPDATE (plus its audit row) and the public
wrapper then issued a separate autocommit ``DELETE FROM admin_sessions``.
A crash or a failed DELETE in that window left the flag set while every token
minted before the operator-forced rotation stayed valid -- precisely the state
the revocation is meant to eliminate.  The session DELETE must execute inside
the same transaction as the flag UPDATE.
"""

import pytest

import src.core.admin as admin_core

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _GapDB:
    """DB double: writes land only while a transaction is open.

    A post-commit (autocommit) DELETE is recorded but does not take effect,
    modelling the gap window between the service's COMMIT and the wrapper's
    old follow-up DELETE.
    """

    def __init__(self, sessions, fail_in_txn_delete=False):
        self.sessions = list(sessions)
        self.flag = 0
        self.in_txn = False
        self._pending = []
        self.committed = False
        self.rolled_back = False
        self.executed = []
        self.fail_in_txn_delete = fail_in_txn_delete

    def fetch_one(self, sql, params=()):
        if "FROM admin_users" in sql:
            return {"id": params[0]}
        return None

    def execute(self, sql, params=()):
        normalized = " ".join(sql.split())
        params = tuple(params)
        self.executed.append((normalized, params, self.in_txn))
        if (
            self.fail_in_txn_delete
            and self.in_txn
            and normalized.startswith("DELETE FROM admin_sessions")
        ):
            raise RuntimeError("session store unavailable")
        if not self.in_txn:
            return _Cursor(0)
        self._pending.append((normalized, params))
        return _Cursor(1)

    def begin_transaction(self):
        self.in_txn = True
        self._pending = []

    def commit(self):
        self.committed = True
        for sql, params in self._pending:
            self._apply(sql, params)
        self._pending = []
        self.in_txn = False

    def rollback(self):
        self.rolled_back = True
        self._pending = []
        self.in_txn = False

    def _apply(self, sql, params):
        if sql.startswith("UPDATE admin_users SET force_password_change"):
            self.flag = 1
        elif sql.startswith("DELETE FROM admin_sessions"):
            target = params[0]
            self.sessions = [row for row in self.sessions if row[0] != target]


def _wire(monkeypatch, db):
    monkeypatch.setattr(admin_core, "_get_db", lambda: db)
    monkeypatch.setattr(
        "src.core.admin.permissions.can_manage_admin",
        lambda db, actor, target: True,
        raising=False,
    )
    monkeypatch.setattr(
        "src.core.admin.permissions.log_admin_action",
        lambda *a, **kw: True,
        raising=False,
    )


def test_session_revocation_rides_flag_update_transaction(monkeypatch):
    db = _GapDB(sessions=[(2, "target-token"), (3, "unrelated-token")])
    _wire(monkeypatch, db)

    ok, message = admin_core.force_password_change(1, 2, "10.0.0.1")

    assert ok is True, message
    assert db.flag == 1
    assert db.committed is True and db.rolled_back is False
    revokes = [
        (sql, was_in_txn)
        for sql, _params, was_in_txn in db.executed
        if sql.startswith("DELETE FROM admin_sessions")
    ]
    # At least one revocation must run *inside* the transaction so it commits
    # together with the flag flip; a post-commit-only DELETE is the gap.
    assert any(was_in_txn for _sql, was_in_txn in revokes), revokes
    assert db.sessions == [(3, "unrelated-token")]


def test_failed_revocation_rolls_back_flag(monkeypatch):
    """A revocation failure must not leave a flag-only partial write."""
    db = _GapDB(sessions=[(2, "target-token")], fail_in_txn_delete=True)
    _wire(monkeypatch, db)

    ok, _message = admin_core.force_password_change(1, 2, "10.0.0.1")

    assert ok is False
    assert db.flag == 0, "flag must roll back with the failed session revocation"
    assert db.rolled_back is True
