"""A rejected admin permission delegation must leave a failed forced-DB audit row.

``create_role`` used to answer a delegation-scope refusal (an admin trying to
mint a role carrying scopes it does not itself hold) with a uniform 403 and
only a log line.  The success path writes a ``role.create`` row through the
forced sink, but the refusal left no operator-trail record of the attempted
privilege escalation.  The refusal now emits a failed privileged action with a
single fixed reason: no submitted permission payload, no email and no raw IP.

Run with::

    pytest -n 0 -q src/tests/security/test_admin_permission_delegation_failed_audit.py
"""

import asyncio
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from src.api.routes.admin import roles as role_routes
from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS

pytestmark = pytest.mark.unit

SECRET_SCOPE = "admin.license.manage"
CLIENT_IP = "203.0.113.9"


def _request():
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/admin/roles",
            "headers": [],
            "client": (CLIENT_IP, 1234),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


class _RoleData:
    name = "escalation-role"
    description = "attempt"
    permissions = {SECRET_SCOPE: True}
    position = None
    confirm_password = "step-up-password"


def _call():
    return asyncio.run(role_routes.create_role(_request(), _RoleData()))


def test_rejected_permission_delegation_reaches_forced_audit_sink():
    seen = []

    def _fake_sink(
        db,
        admin_id,
        action,
        target_type,
        target_id,
        details,
        ip_address=None,
        user_agent=None,
        status="success",
    ):
        seen.append(
            (admin_id, action, status, target_type, target_id, details, ip_address)
        )

    with (
        patch.object(role_routes, "check_host_restriction", lambda r: None),
        patch.object(role_routes, "require_admin_permission", return_value=7),
        patch.object(role_routes, "_require_admin_reauth", lambda *a, **k: None),
        patch("src.api.get_db", return_value=object()),
        patch(
            "src.core.admin.permissions.can_delegate_permissions", return_value=False
        ),
        patch("src.core.admin.permissions.log_admin_action", _fake_sink),
    ):
        with pytest.raises(HTTPException) as exc:
            _call()

    assert exc.value.status_code == 403
    assert len(seen) == 1, "a rejected delegation must emit exactly one failed row"
    admin_id, action, status, target_type, target_id, details, ip_address = seen[0]
    assert (admin_id, action, status, target_type, target_id, ip_address) == (
        7,
        "role.create",
        "failed",
        "admin_role",
        None,
        None,
    )
    assert details == {"reason": "permission_delegation_rejected"}
    serialised = repr(seen)
    assert SECRET_SCOPE not in serialised
    assert CLIENT_IP not in serialised


def test_role_create_is_forced_db_action():
    # The failed row must remain queryable under file-only auditing.
    assert "role.create" in PRIVILEGE_MUTATING_ACTIONS


def test_rejected_delegation_forces_db_row_when_db_audit_disabled():
    calls = []

    class _Logger:
        def log_action(self, db, entry, log_to_file=True, log_to_db=True):
            calls.append((entry.action, entry.status, log_to_db))
            return True

    cfg = {"admin_ui": {"audit": {"log_to_file": False, "log_to_database": False}}}

    with (
        patch.object(role_routes, "check_host_restriction", lambda r: None),
        patch.object(role_routes, "require_admin_permission", return_value=7),
        patch.object(role_routes, "_require_admin_reauth", lambda *a, **k: None),
        patch("src.api.get_db", return_value=object()),
        patch(
            "src.core.admin.permissions.can_delegate_permissions", return_value=False
        ),
        patch("utils.config.get", lambda key, default=None: cfg.get(key, default)),
        patch("src.core.admin.logging.get_admin_logger", return_value=_Logger()),
    ):
        with pytest.raises(HTTPException):
            _call()

    assert calls == [("role.create", "failed", True)]
