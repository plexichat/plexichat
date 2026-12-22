"""A refused admin-user role delegation must leave a failed forced-DB audit row.

``create_admin_user`` and ``update_admin_user`` answered a delegation-scope
refusal (handing a new or retargeted admin a role carrying scopes the actor
does not hold) with a uniform 403 and only a log line. The success paths write
``admin_user.create`` / ``admin_user.update`` through the forced sink, but the
refusals left no operator-trail record of the attempted privilege laundering.
Each refusal now emits a failed privileged action with one fixed reason: no
submitted role payload, email or raw IP.

Run with::

    pytest -n 0 -q src/tests/security/test_admin_user_delegation_failed_audit.py
"""

import asyncio
from contextlib import ExitStack
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from src.api.routes.admin.users import admin_users as route_mod
from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS

pytestmark = pytest.mark.unit

SECRET_SCOPE = "admin.license.manage"
CLIENT_IP = "203.0.113.9"
ROLE_CTX = {
    "role_id": 99,
    "role_pos": 5,
    "role_system": False,
    "current_pos": 10,
}


def _request():
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/admin/users",
            "headers": [],
            "client": (CLIENT_IP, 1234),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


class _Self:
    def _get_db(self):
        return object()

    def _get_auth(self):
        return object()

    def _parse_user_id(self, value):
        return 42


class _CreateData:
    username = "proxy-admin"
    email = "proxy@example.com"
    password = "SecretPass123!"
    role = "escalation-role"


class _UpdateData:
    username = None
    email = None
    password = None
    role = "escalation-role"


def _sink():
    seen = []

    def _log(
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

    return seen, _log


def _refusal(coro, sink, extra=()):
    with ExitStack() as stack:
        stack.enter_context(
            patch.object(route_mod, "check_host_restriction", lambda r: None)
        )
        stack.enter_context(
            patch.object(route_mod, "require_admin_permission", return_value=7)
        )
        # Step-up is covered by test_admin_user_mutation_stepup.py.
        stack.enter_context(patch.object(route_mod, "_require_admin_reauth"))
        stack.enter_context(
            patch.object(
                route_mod, "_load_role_for_delegation", lambda *a, **k: dict(ROLE_CTX)
            )
        )
        stack.enter_context(
            patch(
                "src.core.admin.permissions.can_grant_existing_role", return_value=False
            )
        )
        stack.enter_context(patch("src.core.admin.permissions.log_admin_action", sink))
        for cm in extra:
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as exc:
            asyncio.run(coro())
    return exc.value


def test_create_delegation_refusal_emits_failed_admin_audit():
    seen, sink = _sink()

    exc = _refusal(
        lambda: route_mod.AdminUsersMixin.create_admin_user(
            _Self(), _request(), _CreateData()
        ),
        sink,
    )

    assert exc.status_code == 403
    assert len(seen) == 1, "a refused delegation must emit exactly one failed row"
    admin_id, action, status, target_type, target_id, details, ip_address = seen[0]
    assert (admin_id, action, status, target_type, target_id, ip_address) == (
        7,
        "admin_user.create",
        "failed",
        "admin_user",
        None,
        None,
    )
    assert details == {"reason": "permission_delegation_rejected"}
    serialised = repr(seen)
    assert SECRET_SCOPE not in serialised
    assert CLIENT_IP not in serialised
    assert _CreateData.password not in serialised
    assert _CreateData.email not in serialised


def test_update_delegation_refusal_emits_failed_admin_audit():
    seen, sink = _sink()
    extra = (
        patch.object(
            route_mod,
            "_load_admin_hierarchy",
            lambda *a, **k: {
                "target_exists": True,
                "current_pos": 10,
                "target_pos": 5,
            },
        ),
        patch.object(route_mod, "_can_manage_admin_at", lambda *a, **k: True),
        patch.object(route_mod, "_assert_hierarchy_at_write", lambda *a, **k: None),
    )

    exc = _refusal(
        lambda: route_mod.AdminUsersMixin.update_admin_user(
            _Self(), _request(), "42", _UpdateData()
        ),
        sink,
        extra,
    )

    assert exc.status_code == 403
    assert len(seen) == 1
    admin_id, action, status, target_type, target_id, details, ip_address = seen[0]
    assert (admin_id, action, status, target_type, target_id, ip_address) == (
        7,
        "admin_user.update",
        "failed",
        "admin_user",
        42,
        None,
    )
    assert details == {"reason": "permission_delegation_rejected"}
    serialised = repr(seen)
    assert SECRET_SCOPE not in serialised
    assert CLIENT_IP not in serialised


def test_admin_user_delegation_actions_are_forced_db_actions():
    # Failed rows must stay queryable under file-only auditing.
    assert "admin_user.create" in PRIVILEGE_MUTATING_ACTIONS
    assert "admin_user.update" in PRIVILEGE_MUTATING_ACTIONS
