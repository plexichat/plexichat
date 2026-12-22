"""Admin role assignment (privilege elevation) needs a password step-up.

``POST /admin/roles/assign`` grants a role -- and every scope it carries -- to
an admin. Holding a stolen admin session plus the ``admin.roles`` scope was
enough to plant durable privileges in another account that survive the
revocation of the stolen session, even though the secret-minting
access-token routes, the force-logout/lock/purge routes and the role grant's
own object-level delegation checks all treat a session as insufficient.

These tests drive the real route and the real ``_require_admin_reauth`` gate
(only the low-level password primitives are stubbed) and assert that a
missing, wrong, throttled or failing confirmation is denied before any
hierarchy read or assignment write, while a valid one succeeds, is bound to
the acting admin (not the target), and never leaks the submitted password
into the audit trail.
"""

import asyncio
from contextlib import contextmanager
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

from src.api.routes.admin.roles import RoleAssignment
from src.api.schemas.common import SnowflakeID

ACTOR_ID = 7331
TARGET_ADMIN_ID = 42
ROLE_ID = 7
SECRET = "correct horse battery staple"


def _request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/admin/roles/assign",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


class _Cursor:
    rowcount = 1


class _FakeDB:
    """Minimal DB double: records reads/writes, no existing assignment."""

    def __init__(self):
        self.fetched = []
        self.executed = []

    def fetch_one(self, sql, params=()):
        self.fetched.append((sql, params))
        return None

    def execute(self, sql, params=()):
        self.executed.append((sql, params))
        return _Cursor()


def _hierarchy():
    return {
        "current_pos": 50,
        "target_pos": 0,
        "admin_exists": True,
        "role_pos": 10,
        "role_is_system": False,
        "role_permissions": "{}",
    }


def _call_assign(body, db=None):
    """Invoke the real route; return (response, exception, db, hierarchy mock)."""
    from src.api.routes.admin import roles as routes

    db = db if db is not None else _FakeDB()
    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ACTOR_ID),
        patch.object(routes, "_load_hierarchy", return_value=_hierarchy()) as hierarchy,
        patch("src.api.get_db", return_value=db),
        patch("src.core.admin.permissions.can_delegate_permissions", return_value=True),
        patch("src.core.admin.permissions.log_admin_action") as audit,
        patch.object(routes, "invalidate_privilege_caches"),
        patch.object(routes, "invalidate_admin_read_caches"),
    ):
        try:
            response = asyncio.run(routes.assign_role(_request(), body))
            return response, None, db, hierarchy, audit
        except HTTPException as exc:
            return None, exc, db, hierarchy, audit


@contextmanager
def _gate(password_result=(True, {"username": "admin"}, ""), budget_ok=True):
    """Stub only the primitives the gate reuses; keep the gate itself real."""
    with (
        patch(
            "src.core.admin.auth.helpers._check_admin_password_budget",
            return_value=budget_ok,
        ) as budget,
        patch(
            "src.core.admin.auth.helpers._verify_admin_password",
            return_value=password_result,
        ) as verify,
        patch("src.core.database.reset_rate_limit"),
    ):
        yield budget, verify


def _body(confirm=None, admin_id=TARGET_ADMIN_ID, role_id=ROLE_ID):
    return RoleAssignment(
        admin_id=SnowflakeID(str(admin_id)),
        role_id=SnowflakeID(str(role_id)),
        confirm_password=confirm,
    )


class TestAssignRoleStepUp:
    def test_missing_confirmation_refuses_before_any_lookup(self):
        with _gate() as (budget, verify):
            _resp, exc, db, hierarchy, _audit = _call_assign(_body())
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        # Denied before the hierarchy read: no role/admin existence oracle.
        hierarchy.assert_not_called()
        assert db.executed == []

    def test_wrong_confirmation_refuses_without_assigning(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, db, hierarchy, _audit = _call_assign(_body(confirm=SECRET))
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_called_once()
        # Bound to the acting admin's account, never the target's.
        assert verify.call_args.args[1] == ACTOR_ID
        assert verify.call_args.args[2] == SECRET
        assert SECRET not in str(exc.detail)
        hierarchy.assert_not_called()
        assert db.executed == []

    def test_exhausted_budget_refuses_without_assigning(self):
        with _gate(budget_ok=False) as (budget, verify):
            _resp, exc, db, _hierarchy_mock, _audit = _call_assign(
                _body(confirm=SECRET)
            )
        assert exc is not None and exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        assert db.executed == []

    def test_store_error_fails_closed(self):
        with _gate() as (_budget, verify):
            verify.side_effect = RuntimeError("store unavailable")
            _resp, exc, db, _hierarchy_mock, _audit = _call_assign(
                _body(confirm=SECRET)
            )
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        assert db.executed == []

    def test_valid_confirmation_assigns_without_leaking_secret(self):
        with _gate() as (_budget, verify):
            response, exc, db, _hierarchy_mock, audit = _call_assign(
                _body(confirm=SECRET)
            )
        assert exc is None
        assert response.success is True
        verify.assert_called_once()
        assert verify.call_args.args[1] == ACTOR_ID
        assert verify.call_args.args[2] == SECRET
        assert any(
            "INSERT INTO admin_role_assignments" in sql for sql, _ in db.executed
        )
        assert SECRET not in str(audit.call_args_list)
        assert "confirm_password" not in str(audit.call_args_list)

    def test_gate_is_bound_to_the_actor_not_the_target(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _call_assign(_body(confirm=SECRET, admin_id=999, role_id=1234))
        assert verify.call_args.args[1] == ACTOR_ID
        assert verify.call_args.args[1] not in (999, 1234)
