"""Admin user create/update mutate authority and credentials: step-up needed.

``POST /admin/users`` mints a durable admin credential and grants a role, and
``PUT /admin/users/{id}`` can replace an existing admin's role *and* password.
They are alternate paths to the same privilege mutation that
``POST /admin/roles/assign`` gates with a fresh-password step-up: an
``admin.edit`` holder (without ``admin.roles``) could otherwise use a stolen
admin session to plant an attacker-controlled administrator or take over an
existing one, and the planted authority outlives revocation of that session.

These tests drive the real routes and the real ``_require_admin_reauth`` gate
(only the low-level password primitives are stubbed) and assert that a
missing, wrong, throttled or failing confirmation is denied before any
role/hierarchy lookup or write, while a valid one proceeds, is bound to the
acting admin (not the target), and never leaks the submitted password into the
audit trail.
"""

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from starlette.requests import Request

from src.api.routes.admin.users import admin_users as au
from src.api.routes.admin.users.base import AdminUsersRouterBase

ACTOR_ID = 7331
TARGET_ADMIN_ID = 42
ROLE_ID = 7
SECRET = "correct horse battery staple"


def _request(method="POST", path="/api/v1/admin/users") -> Request:
    return Request(
        {
            "type": "http",
            "method": method,
            "path": path,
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
    """Minimal DB double: records reads/writes, no transaction control."""

    def __init__(self):
        self.fetched = []
        self.executed = []

    def fetch_one(self, sql, params=()):
        self.fetched.append((sql, params))
        if "password_hash" in sql:
            return {"password_hash": "stored-hash"}
        # Username uniqueness probe (and anything else) finds no row.
        return None

    def execute(self, sql, params=()):
        self.executed.append((sql, params))
        return _Cursor()


class _Router(au.AdminUsersMixin, AdminUsersRouterBase):
    pass


def _role_ctx(role_id=ROLE_ID):
    return {
        "role_id": role_id,
        "role_pos": 5,
        "role_system": False,
        "current_pos": 50,
    }


def _hierarchy():
    return {
        "target_exists": True,
        "current_pos": 50,
        "target_pos": 10,
    }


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


def _call_create(body, db=None):
    db = db if db is not None else _FakeDB()
    register = SimpleNamespace(
        register=lambda **kwargs: SimpleNamespace(id=TARGET_ADMIN_ID)
    )
    with (
        patch.object(au, "check_host_restriction"),
        patch.object(au, "require_admin_permission", return_value=ACTOR_ID),
        patch.object(
            au, "_load_role_for_delegation", return_value=_role_ctx()
        ) as role_lookup,
        patch.object(au, "_can_manage_role_at", return_value=True),
        patch.object(au, "_role_permission_write_guard", return_value=("", ())),
        patch.object(au, "invalidate_privilege_caches"),
        patch("src.api.get_db", return_value=db),
        patch("src.api.get_auth", return_value=register),
        patch("src.core.admin.permissions.can_grant_existing_role", return_value=True),
        patch("src.core.admin.permissions.log_admin_action") as audit,
    ):
        try:
            response = asyncio.run(_Router().create_admin_user(_request(), body))
            return response, None, db, role_lookup, audit
        except Exception as exc:  # HTTPException from the route
            return None, exc, db, role_lookup, audit


def _call_update(body, db=None, user_id="42"):
    db = db if db is not None else _FakeDB()
    with (
        patch.object(au, "check_host_restriction"),
        patch.object(au, "require_admin_permission", return_value=ACTOR_ID),
        patch.object(au, "_load_admin_hierarchy", return_value=_hierarchy()) as hier,
        patch.object(au, "_can_manage_admin_at", return_value=True),
        patch.object(au, "_assert_hierarchy_at_write"),
        patch.object(au, "_load_role_for_delegation", return_value=_role_ctx()),
        patch.object(au, "_can_manage_role_at", return_value=True),
        patch.object(au, "_role_permission_write_guard", return_value=("", ())),
        patch.object(au, "invalidate_privilege_caches"),
        patch("src.api.get_db", return_value=db),
        patch("src.core.admin.permissions.can_grant_existing_role", return_value=True),
        patch("src.core.admin.permissions.log_admin_action") as audit,
    ):
        try:
            response = asyncio.run(
                _Router().update_admin_user(
                    _request("PUT", f"/api/v1/admin/users/{user_id}"),
                    user_id,
                    body,
                )
            )
            return response, None, db, hier, audit
        except Exception as exc:  # HTTPException from the route
            return None, exc, db, hier, audit


def _create_body(confirm=None):
    return au.AdminUserCreate(
        username="planted",
        email="planted@example.com",
        password="attacker-chosen",
        role="moderator",
        confirm_password=confirm,
    )


def _update_body(confirm=None):
    return au.AdminUserUpdate(role="moderator", confirm_password=confirm)


class TestAdminUserCreateStepUp:
    def test_missing_confirmation_refuses_before_role_lookup(self):
        with _gate() as (budget, verify):
            _resp, exc, db, role_lookup, _audit = _call_create(_create_body())
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        # Denied before the role lookup: no role existence oracle, no writes.
        role_lookup.assert_not_called()
        assert db.executed == []

    def test_wrong_confirmation_is_bound_to_the_actor_and_writes_nothing(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, db, role_lookup, _audit = _call_create(
                _create_body(confirm=SECRET)
            )
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_called_once()
        assert verify.call_args.args[1] == ACTOR_ID
        assert verify.call_args.args[2] == SECRET
        assert SECRET not in str(exc.detail)
        role_lookup.assert_not_called()
        assert db.executed == []

    def test_store_error_fails_closed(self):
        with _gate() as (_budget, verify):
            verify.side_effect = RuntimeError("store unavailable")
            _resp, exc, db, _role_lookup, _audit = _call_create(
                _create_body(confirm=SECRET)
            )
        assert exc is not None and exc.status_code == 401
        assert db.executed == []

    def test_valid_confirmation_creates_admin_without_leaking_secret(self):
        with _gate() as (_budget, verify):
            response, exc, db, _role_lookup, audit = _call_create(
                _create_body(confirm=SECRET)
            )
        assert exc is None
        assert response.success is True
        verify.assert_called_once()
        assert verify.call_args.args[1] == ACTOR_ID
        assert verify.call_args.args[2] == SECRET
        assert any("INSERT INTO admin_users" in sql for sql, _ in db.executed)
        assert any(
            "INSERT INTO admin_role_assignments" in sql for sql, _ in db.executed
        )
        assert SECRET not in str(audit.call_args_list)
        assert "confirm_password" not in str(audit.call_args_list)


class TestAdminUserUpdateStepUp:
    def test_missing_confirmation_refuses_before_hierarchy_lookup(self):
        with _gate() as (budget, verify):
            _resp, exc, db, hierarchy, _audit = _call_update(_update_body())
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        hierarchy.assert_not_called()
        assert db.executed == []

    def test_invalid_target_id_keeps_its_400_before_the_gate(self):
        with _gate() as (_budget, verify):
            _resp, exc, _db, hierarchy, _audit = _call_update(
                _update_body(confirm=SECRET), user_id="1_2"
            )
        assert exc is not None and exc.status_code == 400
        verify.assert_not_called()
        hierarchy.assert_not_called()

    def test_wrong_confirmation_is_bound_to_the_actor_and_retargets_nothing(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, db, hierarchy, _audit = _call_update(
                _update_body(confirm=SECRET)
            )
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        assert verify.call_args.args[1] == ACTOR_ID
        assert verify.call_args.args[1] != TARGET_ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        hierarchy.assert_not_called()
        assert db.executed == []

    def test_exhausted_budget_refuses_without_retargeting(self):
        with _gate(budget_ok=False) as (budget, verify):
            _resp, exc, db, _hierarchy, _audit = _call_update(
                _update_body(confirm=SECRET)
            )
        assert exc is not None and exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        assert db.executed == []

    def test_valid_confirmation_retargets_without_leaking_secret(self):
        with _gate() as (_budget, _verify):
            response, exc, db, _hierarchy, audit = _call_update(
                _update_body(confirm=SECRET)
            )
        assert exc is None
        assert response.success is True
        assert any(
            "DELETE FROM admin_role_assignments" in sql for sql, _ in db.executed
        )
        assert any(
            "INSERT INTO admin_role_assignments" in sql for sql, _ in db.executed
        )
        assert SECRET not in str(audit.call_args_list)
        assert "confirm_password" not in str(audit.call_args_list)
