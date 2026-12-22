"""Rejected role update / role assignment delegations must leave failed forced-DB audit rows.

``create_role`` used to answer a delegation-scope refusal with a uniform 403 and
no operator-trail row; that gap was closed.  The sibling mutation routes
``update_role`` and ``assign_role`` still refuse the same privilege-escalation
attempt (an admin trying to grant scopes it does not itself hold) with a uniform
403 and only a log line, while their success paths write ``role.update`` /
``role.assign`` rows through the forced sink.  Each refusal now emits one failed
privileged action with a single fixed reason: no submitted permission payload,
no email and no raw IP.

Run with::

    pytest -n 0 -q src/tests/security/test_admin_role_delegation_failed_audit.py
"""

import asyncio
from contextlib import ExitStack
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from src.api.routes.admin import roles as role_routes
from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS

pytestmark = pytest.mark.unit

SECRET_SCOPE = "admin.license.manage"
CLIENT_IP = "203.0.113.9"
CLIENT_EMAIL = "victim@example.test"
RAW_TOKEN = "plx_live_0123456789abcdef"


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


class _RoleUpdate:
    description = None
    permissions = {SECRET_SCOPE: True}
    # The route reads the step-up confirmation from the body; the gate itself
    # is stubbed in these tests (see test_admin_role_catalog_stepup.py).
    confirm_password = None


class _Assignment:
    admin_id = 42
    role_id = 11
    confirm_password = None


def _hierarchy_update():
    return {
        "current_pos": 50,
        "target_pos": 0,
        "admin_exists": True,
        "role_pos": 10,
        "role_is_system": False,
        "role_permissions": None,
    }


def _hierarchy_assign():
    return {
        "current_pos": 50,
        "target_pos": 0,
        "admin_exists": True,
        "role_pos": 10,
        "role_is_system": False,
        "role_permissions": {SECRET_SCOPE: True},
    }


def _call_update():
    return asyncio.run(role_routes.update_role(_request(), 11, _RoleUpdate()))


def _call_assign():
    return asyncio.run(role_routes.assign_role(_request(), _Assignment()))


def _sink():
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

    return seen, _fake_sink


def _enter_common(stack, sink):
    stack.enter_context(
        patch.object(role_routes, "check_host_restriction", lambda r: None)
    )
    stack.enter_context(
        patch.object(role_routes, "require_admin_permission", return_value=7)
    )
    stack.enter_context(patch("src.api.get_db", return_value=object()))
    stack.enter_context(
        patch("src.core.admin.permissions.can_delegate_permissions", return_value=False)
    )
    stack.enter_context(patch("src.core.admin.permissions.log_admin_action", sink))
    # Step-up is covered by test_admin_role_assignment_stepup.py.
    stack.enter_context(patch.object(role_routes, "_require_admin_reauth"))


def _assert_fixed_reason(seen, expected):
    admin_id, action, status, target_type, target_id, details, ip_address = seen[0]
    assert (admin_id, action, status, target_type, target_id, ip_address) == expected
    assert details == {"reason": "permission_delegation_rejected"}
    serialised = repr(seen)
    assert SECRET_SCOPE not in serialised
    assert CLIENT_IP not in serialised
    assert CLIENT_EMAIL not in serialised
    assert RAW_TOKEN not in serialised


def test_rejected_role_update_delegation_reaches_forced_audit_sink():
    seen, sink = _sink()
    with ExitStack() as stack:
        _enter_common(stack, sink)
        stack.enter_context(
            patch.object(
                role_routes, "_load_hierarchy", return_value=_hierarchy_update()
            )
        )
        stack.enter_context(
            patch(
                "src.core.admin.permissions.validate_delegable_permissions",
                return_value={SECRET_SCOPE: True},
            )
        )
        with pytest.raises(HTTPException) as exc:
            _call_update()

    assert exc.value.status_code == 403
    assert len(seen) == 1, (
        "a rejected role-update delegation must emit exactly one failed row"
    )
    _assert_fixed_reason(seen, (7, "role.update", "failed", "admin_role", 11, None))


def test_rejected_role_assignment_delegation_reaches_forced_audit_sink():
    seen, sink = _sink()
    with ExitStack() as stack:
        _enter_common(stack, sink)
        stack.enter_context(
            patch.object(
                role_routes, "_load_hierarchy", return_value=_hierarchy_assign()
            )
        )
        with pytest.raises(HTTPException) as exc:
            _call_assign()

    assert exc.value.status_code == 403
    assert len(seen) == 1, (
        "a rejected role-assignment delegation must emit exactly one failed row"
    )
    _assert_fixed_reason(seen, (7, "role.assign", "failed", "admin_user", 42, None))


def test_role_update_and_assign_are_forced_db_actions():
    assert "role.update" in PRIVILEGE_MUTATING_ACTIONS
    assert "role.assign" in PRIVILEGE_MUTATING_ACTIONS


@pytest.mark.parametrize(
    "call,hierarchy,validate_patch,expected_action",
    [
        (
            _call_update,
            _hierarchy_update(),
            "src.core.admin.permissions.validate_delegable_permissions",
            "role.update",
        ),
        (_call_assign, _hierarchy_assign(), None, "role.assign"),
    ],
)
def test_rejected_delegation_forces_db_row_when_db_audit_disabled(
    call, hierarchy, validate_patch, expected_action
):
    calls = []

    class _Logger:
        def log_action(self, db, entry, log_to_file=True, log_to_db=True):
            calls.append((entry.action, entry.status, log_to_db))
            return True

    cfg = {"admin_ui": {"audit": {"log_to_file": False, "log_to_database": False}}}
    with ExitStack() as stack:
        stack.enter_context(
            patch.object(role_routes, "check_host_restriction", lambda r: None)
        )
        stack.enter_context(
            patch.object(role_routes, "require_admin_permission", return_value=7)
        )
        stack.enter_context(patch("src.api.get_db", return_value=object()))
        # Step-up is covered by test_admin_role_assignment_stepup.py.
        stack.enter_context(patch.object(role_routes, "_require_admin_reauth"))
        stack.enter_context(
            patch.object(role_routes, "_load_hierarchy", return_value=hierarchy)
        )
        stack.enter_context(
            patch(
                "src.core.admin.permissions.can_delegate_permissions",
                return_value=False,
            )
        )
        stack.enter_context(
            patch("utils.config.get", lambda key, default=None: cfg.get(key, default))
        )
        stack.enter_context(
            patch("src.core.admin.logging.get_admin_logger", return_value=_Logger())
        )
        if validate_patch:
            stack.enter_context(
                patch(validate_patch, return_value={SECRET_SCOPE: True})
            )
        with pytest.raises(HTTPException):
            call()

    assert calls == [(expected_action, "failed", True)]
