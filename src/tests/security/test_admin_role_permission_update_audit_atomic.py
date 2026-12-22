"""Regression: an admin role permission update and its operator trail must commit together.

``update_role`` wrote ``admin_roles.permissions`` with an autocommit
``db.execute`` and only then called ``log_admin_action`` (a separate
``INSERT INTO admin_audit_log``). A failed audit write left a widened/narrowed
privilege map with no audit row -- a privilege/state inconsistency. The
permission UPDATE and the audit row must be one transaction.
"""

import asyncio
import json
import sqlite3
from contextlib import ExitStack
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from src.api.routes.admin import roles as role_routes
from src.api.routes.admin.roles import RoleUpdate
from src.api.schemas.common import SnowflakeIDParam

pytestmark = pytest.mark.unit

OLD = json.dumps({"users.read": True})
NEW = json.dumps({"users.read": True, "users.write": True})


class _AuditInsertFailure(RuntimeError):
    pass


class _Db:
    """DB double with real sqlite autocommit / BEGIN / COMMIT / ROLLBACK semantics."""

    def __init__(self, fail_audit=False):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute(
            "CREATE TABLE admin_roles (id INTEGER PRIMARY KEY, permissions TEXT, "
            "description TEXT, is_system INTEGER, position INTEGER, updated_at INTEGER)"
        )
        self.conn.execute(
            "CREATE TABLE admin_audit_log (id INTEGER PRIMARY KEY, admin_id INTEGER, "
            "action TEXT, target_type TEXT, target_id INTEGER, details TEXT, "
            "ip_address TEXT, created_at INTEGER)"
        )
        self.conn.execute(
            "INSERT INTO admin_roles VALUES (11, ?, 'old', 0, 5, 0)", (OLD,)
        )
        self.conn.commit()
        self.fail_audit = fail_audit

    def execute(self, sql, params=None):
        if "INSERT INTO ADMIN_AUDIT_LOG" in sql.upper() and self.fail_audit:
            raise _AuditInsertFailure("injected audit insert failure")
        return self.conn.execute(sql, params or ())

    def begin_transaction(self):
        self.conn.execute("BEGIN")

    def commit(self):
        self.conn.execute("COMMIT")

    def rollback(self):
        self.conn.execute("ROLLBACK")

    def permissions(self):
        return self.conn.execute(
            "SELECT permissions FROM admin_roles WHERE id = 11"
        ).fetchone()[0]

    def audits(self, action):
        return self.conn.execute(
            "SELECT COUNT(*) FROM admin_audit_log WHERE action = ?", (action,)
        ).fetchone()[0]


def _request():
    return Request(
        {
            "type": "http",
            "method": "PUT",
            "path": "/api/v1/admin/roles/11",
            "headers": [],
            "client": ("203.0.113.9", 1234),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


def _hierarchy():
    return {
        "current_pos": 50,
        "target_pos": 10,
        "admin_exists": True,
        "role_pos": 5,
        "role_is_system": False,
        "role_permissions": OLD,
    }


def _audit_sink(db):
    """Stand-in for log_admin_action: the same separate audit INSERT.

    Like the real helper it swallows sink failures and returns False, so the
    route must inspect the return value rather than relying on an exception.
    """

    def sink(
        d,
        admin_id,
        action,
        target_type,
        target_id,
        details,
        ip_address=None,
        user_agent=None,
        status="success",
    ):
        try:
            d.execute(
                "INSERT INTO admin_audit_log "
                "(admin_id, action, target_type, target_id, details, ip_address, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 0)",
                (admin_id, action, target_type, target_id, str(details), ip_address),
            )
        except _AuditInsertFailure:
            return False
        return True

    return sink


def _call_update(db):
    with ExitStack() as stack:
        stack.enter_context(
            patch.object(role_routes, "check_host_restriction", lambda r: None)
        )
        stack.enter_context(
            patch.object(role_routes, "_require_role_manager", return_value=7)
        )
        # Step-up is covered by test_admin_role_catalog_stepup.py; this test
        # pins the atomicity of the permission write and its audit row.
        stack.enter_context(patch.object(role_routes, "_require_admin_reauth"))
        stack.enter_context(
            patch.object(role_routes, "_load_hierarchy", return_value=_hierarchy())
        )
        stack.enter_context(patch("src.api.get_db", return_value=db))
        stack.enter_context(patch.object(role_routes, "invalidate_privilege_caches"))
        stack.enter_context(patch.object(role_routes, "invalidate_admin_read_caches"))
        stack.enter_context(
            patch(
                "src.core.admin.permissions.validate_delegable_permissions",
                side_effect=lambda p: p,
            )
        )
        stack.enter_context(
            patch(
                "src.core.admin.permissions.can_delegate_permissions",
                return_value=True,
            )
        )
        stack.enter_context(
            patch("src.core.admin.permissions.log_admin_action", _audit_sink(db))
        )
        try:
            result = asyncio.run(
                role_routes.update_role(
                    _request(),
                    SnowflakeIDParam(11),
                    RoleUpdate(permissions={"users.read": True, "users.write": True}),
                )
            )
            return result, None
        except HTTPException as exc:
            return None, exc


def test_permission_update_rolls_back_when_audit_insert_fails():
    db = _Db(fail_audit=True)
    _call_update(db)
    assert db.permissions() == OLD, (
        "role permissions survived a failed audit write -- privilege row and "
        "audit row must be committed atomically"
    )
    assert db.audits("role.update") == 0


def test_permission_update_commits_with_audit_when_audit_succeeds():
    db = _Db(fail_audit=False)
    result, exc = _call_update(db)
    assert exc is None
    assert result is not None
    assert db.permissions() == NEW
    assert db.audits("role.update") == 1
