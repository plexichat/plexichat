"""Admin status toggle must revoke sessions atomically with the lock-state write.

``toggle_admin_user_status`` flips ``auth_users.account_locked`` and then issues
a separate ``DELETE FROM admin_sessions`` for the target. SQLite runs with
``isolation_level=None`` (each ``execute()`` commits immediately), so the old
back-to-back autocommit writes left a half-transition: a crash or a failed
session DELETE after the state write left a "disabled" admin whose pre-disable
admin sessions were still live. Both writes must share one transaction so a
failure anywhere rolls the whole disable back.
"""

import asyncio
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import HTTPException, Request

import src.api as api
from src.api.routes.admin.users import admin_users as au
from src.api.routes.admin.users.base import AdminUsersRouterBase
from src.core.admin import permissions as perm_core

pytestmark = [pytest.mark.security, pytest.mark.unit]

TARGET_ID = 2
ACTOR_ID = 1


class _Cursor:
    def __init__(self, rowcount=1):
        self.rowcount = rowcount


class _TxnDB:
    """DB double: writes persist only on commit; a failure discards them."""

    def __init__(self, fail_on=None, account_locked=0):
        self.account_locked = account_locked
        self.sessions = [(TARGET_ID, "target-token"), (99, "unrelated-token")]
        self.in_txn = False
        self._pending = []
        self.executed = []
        self.committed = False
        self.rolled_back = False
        self.fail_on = fail_on

    def fetch_one(self, sql, params=()):
        return {
            "target_exists": True,
            "current_pos": 100,
            "target_pos": 50,
            "account_locked": self.account_locked,
        }

    def execute(self, sql, params=()):
        norm = " ".join(sql.split())
        params = tuple(params)
        self.executed.append((norm, self.in_txn, params))
        if self.fail_on and self.fail_on in norm:
            raise RuntimeError("injected failure: " + norm)
        if self.in_txn:
            self._pending.append((norm, params))
            return _Cursor(1)
        self._apply(norm, params)
        return _Cursor(1)

    def begin_transaction(self):
        self.in_txn = True
        self._pending = []
        self.committed = False
        self.rolled_back = False

    def commit(self):
        for sql, params in self._pending:
            self._apply(sql, params)
        self._pending = []
        self.in_txn = False
        self.committed = True

    def rollback(self):
        self._pending = []
        self.in_txn = False
        self.rolled_back = True

    def _apply(self, sql, params):
        if sql.startswith("UPDATE auth_users SET account_locked"):
            self.account_locked = params[0]
        elif sql.startswith("DELETE FROM admin_sessions"):
            target = params[0]
            self.sessions = [row for row in self.sessions if row[0] != target]


class _Router(au.AdminUsersMixin, AdminUsersRouterBase):
    pass


def _request() -> Request:
    return cast(Request, SimpleNamespace(client=None))


def _wire(monkeypatch, db):
    monkeypatch.setattr(au, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(au, "require_admin_permission", lambda request, perm: ACTOR_ID)
    # Step-up is covered by test_admin_destructive_stepup.py.
    monkeypatch.setattr(au, "_require_admin_reauth", lambda *a, **k: None)
    monkeypatch.setattr(api, "get_db", lambda: db)
    monkeypatch.setattr(perm_core, "log_admin_action", lambda *a, **k: True)
    monkeypatch.setattr(au, "invalidate_privilege_caches", lambda: None)
    import src.api.websocket as ws

    monkeypatch.setattr(ws, "is_setup", lambda: False)


def _run():
    asyncio.run(_Router().toggle_admin_user_status(_request(), str(TARGET_ID)))


def _writes(db, prefix):
    return [
        (norm, in_txn) for norm, in_txn, _p in db.executed if norm.startswith(prefix)
    ]


def test_state_write_and_session_revoke_share_one_transaction(monkeypatch):
    db = _TxnDB()
    _wire(monkeypatch, db)

    _run()

    assert db.committed is True and db.rolled_back is False
    assert db.account_locked == 1
    assert db.sessions == [(99, "unrelated-token")]
    state_writes = _writes(db, "UPDATE auth_users SET account_locked")
    revoke_writes = _writes(db, "DELETE FROM admin_sessions")
    assert state_writes and revoke_writes, db.executed
    assert all(in_txn for _sql, in_txn in state_writes), state_writes
    assert all(in_txn for _sql, in_txn in revoke_writes), revoke_writes


def test_session_revoke_failure_rolls_back_lock_state(monkeypatch):
    db = _TxnDB(fail_on="DELETE FROM admin_sessions")
    _wire(monkeypatch, db)

    with pytest.raises(HTTPException):
        _run()

    assert db.rolled_back is True and db.committed is False
    assert db.account_locked == 0, "state write must roll back with failed revoke"
    assert (TARGET_ID, "target-token") in db.sessions, "target session must stay live"


def test_state_write_failure_prevents_session_revoke(monkeypatch):
    db = _TxnDB(fail_on="UPDATE auth_users SET account_locked")
    _wire(monkeypatch, db)

    with pytest.raises(HTTPException):
        _run()

    assert db.rolled_back is True and db.committed is False
    assert db.account_locked == 0
    assert not _writes(db, "DELETE FROM admin_sessions"), (
        "no session revoke may run when the state write failed"
    )
    assert (TARGET_ID, "target-token") in db.sessions
