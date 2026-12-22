"""Admin role retarget must be atomic across old-role removal and new-role grant.

``update_admin_user`` removed the target's existing ``admin_role_assignments``
row and then wrote the replacement in a second, autocommitted statement.
SQLite runs with isolation_level=None, so the DELETE committed before the
guarded INSERT. A failure of that INSERT -- a DB error, or the CAS guard
missing after a concurrent widening of the role payload (the HTTPException
409 path) -- left the target admin with NO role at all, while cached auth
context still carried the old scopes: a privilege/credential inconsistency
that survives the failed request. These tests drive both failure modes with
a transactional in-memory double and prove the old assignment survives.
"""

import asyncio
import json
import sqlite3
from contextlib import ExitStack
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request

import src.api as api
from src.api.routes.admin.users import admin_users as au
from src.api.routes.admin.users.base import AdminUsersRouterBase
from src.core.admin import permissions as perm_core

pytestmark = pytest.mark.unit

BENIGN = json.dumps({"admin.read": True, "admin.edit": True})
WIDENED = json.dumps({"admin.read": True, "admin.edit": True, "config.security": True})
HELD = frozenset({"admin.read", "admin.edit"})

SCHEMA = """
CREATE TABLE auth_users (
  id INTEGER PRIMARY KEY, username TEXT, email TEXT,
  password_hash TEXT, account_locked INTEGER DEFAULT 0
);
CREATE TABLE admin_users (
  id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT,
  email TEXT, created_at INTEGER, must_setup_otp INTEGER DEFAULT 0
);
CREATE TABLE admin_roles (
  id INTEGER PRIMARY KEY, name TEXT UNIQUE, description TEXT,
  permissions TEXT NOT NULL, created_at INTEGER, created_by INTEGER,
  is_system INTEGER DEFAULT 0, position INTEGER DEFAULT 10
);
CREATE TABLE admin_role_assignments (
  admin_id INTEGER NOT NULL, role_id INTEGER NOT NULL,
  assigned_at INTEGER, assigned_by INTEGER,
  PRIMARY KEY (admin_id, role_id)
);
"""


class _TxnDB:
    """sqlite double with real transaction control and injectable failures."""

    def __init__(self, *, widen_at_snapshot=False, fail_insert=False):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.widen_at_snapshot = widen_at_snapshot
        self.fail_insert = fail_insert
        self.widened = False
        self.rollbacks = 0
        self.commits = 0

        self.conn.execute(
            "INSERT INTO auth_users (id, username, password_hash, account_locked) "
            "VALUES (1, 'actor', 'h', 0), (2, 'target', 'h', 0)"
        )
        self.conn.execute(
            "INSERT INTO admin_users (id, username, password_hash) "
            "VALUES (1, 'actor', 'h'), (2, 'target', 'h')"
        )
        self.conn.execute(
            "INSERT INTO admin_roles "
            "(id, name, permissions, created_at, created_by, position) "
            "VALUES (10, 'actor-role', '{}', 0, 1, 100), "
            "(20, 'target-role', '{}', 0, 1, 50), "
            "(30, 'moderator', ?, 0, 1, 5)",
            (BENIGN,),
        )
        # The target starts with a real role; the retarget must not leave it
        # role-less when the replacement write fails.
        self.conn.execute(
            "INSERT INTO admin_role_assignments VALUES (1, 10, 0, 1), (2, 20, 0, 1)"
        )

    def begin_transaction(self):
        self.conn.execute("BEGIN")

    def commit(self):
        self.conn.execute("COMMIT")
        self.commits += 1

    def rollback(self):
        self.conn.execute("ROLLBACK")
        self.rollbacks += 1

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params or ()).fetchone()
        if (
            self.widen_at_snapshot
            and not self.widened
            and "select permissions from admin_roles where id = ?"
            in " ".join(sql.split()).lower()
        ):
            self.conn.execute(
                "UPDATE admin_roles SET permissions = ? WHERE id = 30", (WIDENED,)
            )
            self.widened = True
        return row

    def execute(self, sql, params=()):
        if self.fail_insert and "INSERT INTO admin_role_assignments" in sql:
            raise RuntimeError("simulated role-assignment INSERT failure")
        return self.conn.execute(sql, params or ())

    def assignment(self, admin_id, role_id):
        return self.conn.execute(
            "SELECT 1 FROM admin_role_assignments WHERE admin_id = ? AND role_id = ?",
            (admin_id, role_id),
        ).fetchone()


class _Router(au.AdminUsersMixin, AdminUsersRouterBase):
    pass


def _request():
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/admin/users",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


def _update(db):
    stack = ExitStack()
    with stack:
        for patcher in (
            patch.object(au, "check_host_restriction"),
            patch.object(au, "require_admin_permission", return_value=1),
            # Step-up is covered by test_admin_user_mutation_stepup.py.
            patch.object(au, "_require_admin_reauth"),
            patch.object(api, "get_db", return_value=db),
            patch.object(perm_core, "log_admin_action"),
            patch.object(au, "invalidate_privilege_caches"),
            patch.object(perm_core, "get_admin_granted_permissions", return_value=HELD),
        ):
            stack.enter_context(patcher)
        return asyncio.run(
            _Router().update_admin_user(
                _request(), "2", au.AdminUserUpdate(role="moderator")
            )
        )


def test_old_role_survives_hard_insert_failure():
    db = _TxnDB(fail_insert=True)
    with pytest.raises(HTTPException):
        _update(db)
    # Non-vacuous: the failure really landed on the replacement INSERT.
    assert db.rollbacks >= 1
    # The old role assignment must NOT have been left deleted by the failed
    # retarget: a half-transition leaves the admin with no role at all.
    assert db.assignment(2, 20) is not None
    assert db.assignment(2, 30) is None


def test_old_role_survives_cas_miss():
    db = _TxnDB(widen_at_snapshot=True)
    with pytest.raises(HTTPException) as exc:
        _update(db)
    assert exc.value.status_code == 409
    assert db.widened is True
    assert db.rollbacks >= 1
    assert db.assignment(2, 20) is not None
    assert db.assignment(2, 30) is None


def test_normal_retarget_still_commits():
    db = _TxnDB()
    _update(db)
    assert db.commits >= 1
    assert db.assignment(2, 30) is not None
    assert db.assignment(2, 20) is None
