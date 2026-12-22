"""Creating an admin must not leave a credential with no role on a failed grant.

``create_admin_user`` writes the ``auth_users`` / ``admin_users`` credential
rows and then a CAS-guarded ``admin_role_assignments`` row as separate SQLite
autocommit statements (SQLite runs with ``isolation_level=None``). A failed
second write -- a DB error, or the 409 compare-and-swap miss after a
concurrent widening of the role's scopes -- used to leave a fully usable admin
credential (known password hash, ``must_setup_otp``) with NO role assignment,
while the caller was told the creation failed. The grant and the credential
must land in ONE transaction so a failed grant rolls the credential back.
"""

import asyncio
import json
import sqlite3
from contextlib import ExitStack
from types import SimpleNamespace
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


class _DB:
    """SQLite double with autocommit + real transaction control."""

    def __init__(self, widen_at_snapshot: bool, fail_insert: bool = False):
        # Match the production driver: each execute() commits immediately
        # unless an explicit begin_transaction() is in effect.
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.widen_at_snapshot = widen_at_snapshot
        self.fail_insert = fail_insert
        self.widened = False

        self.conn.execute(
            "INSERT INTO auth_users (id, username, password_hash, account_locked) "
            "VALUES (1, 'actor', 'h', 0)"
        )
        self.conn.execute(
            "INSERT INTO admin_users (id, username, password_hash) "
            "VALUES (1, 'actor', 'h')"
        )
        self.conn.execute(
            "INSERT INTO admin_roles "
            "(id, name, permissions, created_at, created_by, position) "
            "VALUES (10, 'actor-role', '{}', 0, 1, 100), "
            "(30, 'moderator', ?, 0, 1, 5)",
            (BENIGN,),
        )
        self.conn.execute("INSERT INTO admin_role_assignments VALUES (1, 10, 0, 1)")

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params or ()).fetchone()
        q = " ".join(sql.split()).lower()
        if (
            self.widen_at_snapshot
            and not self.widened
            and q == "select permissions from admin_roles where id = ?"
        ):
            self.conn.execute(
                "UPDATE admin_roles SET permissions = ? WHERE id = 30", (WIDENED,)
            )
            self.widened = True
        return row

    def execute(self, sql, params=()):
        if self.fail_insert and "INSERT INTO admin_role_assignments" in sql:
            raise sqlite3.OperationalError("simulated grant insert failure")
        return self.conn.execute(sql, params or ())

    def begin_transaction(self):
        self.conn.execute("BEGIN")

    def commit(self):
        self.conn.commit()

    def rollback(self):
        self.conn.rollback()

    def admin_user_exists(self, uid=42):
        return (
            self.conn.execute(
                "SELECT 1 FROM admin_users WHERE id = ?", (uid,)
            ).fetchone()
            is not None
        )

    def auth_user_exists(self, uid=42):
        return (
            self.conn.execute(
                "SELECT 1 FROM auth_users WHERE id = ?", (uid,)
            ).fetchone()
            is not None
        )

    def assignment(self, admin_id, role_id=30):
        return self.conn.execute(
            "SELECT 1 FROM admin_role_assignments WHERE admin_id = ? AND role_id = ?",
            (admin_id, role_id),
        ).fetchone()

    def role_permissions(self):
        return self.conn.execute(
            "SELECT permissions FROM admin_roles WHERE id = 30"
        ).fetchone()[0]


class _Router(au.AdminUsersMixin, AdminUsersRouterBase):
    pass


def _request() -> Request:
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


def _register(db):
    """Auth-manager double: persists a real auth_users credential row."""

    def register(**kw):
        db.conn.execute(
            "INSERT INTO auth_users (id, username, email, password_hash, account_locked) "
            "VALUES (42, ?, ?, 'h', 0)",
            (kw["username"], kw["email"]),
        )
        return SimpleNamespace(id=42)

    return register


def _create(db):
    stack = ExitStack()
    with stack:
        stack.enter_context(patch.object(au, "check_host_restriction"))
        stack.enter_context(
            patch.object(au, "require_admin_permission", return_value=1)
        )
        # Step-up is covered by test_admin_user_mutation_stepup.py; this test
        # isolates the credential/grant atomicity of the write path.
        stack.enter_context(patch.object(au, "_require_admin_reauth"))
        stack.enter_context(patch.object(api, "get_db", return_value=db))
        stack.enter_context(
            patch.object(
                api, "get_auth", return_value=SimpleNamespace(register=_register(db))
            )
        )
        stack.enter_context(patch.object(perm_core, "log_admin_action"))
        stack.enter_context(patch.object(au, "invalidate_privilege_caches"))
        stack.enter_context(
            patch.object(perm_core, "get_admin_granted_permissions", return_value=HELD)
        )
        return asyncio.run(
            _Router().create_admin_user(
                _request(),
                au.AdminUserCreate(
                    username="mod",
                    email="m@example.com",
                    password="pw",
                    role="moderator",
                ),
            )
        )


class TestCreateAdminUserGrantAtomicity:
    def test_normal_creation_commits_credential_and_grant(self):
        db = _DB(widen_at_snapshot=False)
        _create(db)
        assert db.auth_user_exists(42) is True
        assert db.admin_user_exists(42) is True
        assert db.assignment(42) is not None

    def test_cas_miss_does_not_leave_orphan_admin_credential(self):
        db = _DB(widen_at_snapshot=True)
        with pytest.raises(HTTPException) as exc:
            _create(db)
        assert exc.value.status_code == 409
        assert db.widened is True
        assert json.loads(db.role_permissions())["config.security"] is True
        # The escalated role was not attached.
        assert db.assignment(42) is None
        # And the half-created credential must not survive the failed grant.
        assert db.admin_user_exists(42) is False
        assert db.auth_user_exists(42) is False

    def test_db_failure_on_grant_does_not_leave_orphan_admin_credential(self):
        db = _DB(widen_at_snapshot=False, fail_insert=True)
        with pytest.raises(HTTPException) as exc:
            _create(db)
        assert exc.value.status_code == 500
        assert db.admin_user_exists(42) is False
        assert db.auth_user_exists(42) is False
