"""Role catalog and role-removal admin routes require a fresh-password step-up.

``POST /admin/roles`` mints a privilege bundle, ``PUT /admin/roles/{id}``
rewrites the scopes of every holder, ``DELETE /admin/roles/{id}`` destroys a
bundle and ``DELETE /admin/roles/{admin_id}/{role_id}`` strips a grant. All
four are authority mutations: a stolen admin session holding only
``admin.roles`` must not perform them alone -- the same reasoning that already
gates ``/admin/roles/assign``.

These tests drive the real routes and the real ``_require_admin_reauth`` gate
(only the low-level password primitives are stubbed) and assert that a
missing, wrong, throttled or failing confirmation is denied before any
hierarchy/context read or write, while a valid one proceeds and is bound to
the acting admin (not the target admin or role).
"""

import asyncio
from contextlib import contextmanager
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from src.api.routes.admin import roles as routes
from src.api.routes.admin.roles import RoleActionConfirm, RoleCreate, RoleUpdate

pytestmark = [pytest.mark.security, pytest.mark.unit]

ACTOR_ID = 7331
TARGET_ADMIN_ID = 42
ROLE_ID = 7
SECRET = "correct horse battery staple"
UNIFORM_ERROR = "Step-up authentication required"


def _request(method="POST", path="/api/v1/admin/roles") -> Request:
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
    def __init__(self, rowcount=1):
        self.rowcount = rowcount


class _FakeDB:
    """Minimal DB double: records reads/writes, no pre-existing rows."""

    def __init__(self, fetch_one_result=None, rowcount=1):
        self.fetched = []
        self.executed = []
        self.committed = False
        self.rolled_back = False
        self._fetch_one_result = fetch_one_result
        self._rowcount = rowcount

    def fetch_one(self, sql, params=()):
        self.fetched.append((" ".join(str(sql).split()), tuple(params or ())))
        return self._fetch_one_result

    def execute(self, sql, params=()):
        self.executed.append((" ".join(str(sql).split()), tuple(params or ())))
        return _Cursor(self._rowcount)

    def begin_transaction(self):
        pass

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True


def _role_hierarchy():
    return {
        "current_pos": 50,
        "target_pos": 0,
        "admin_exists": True,
        "role_pos": 10,
        "role_is_system": False,
        "role_permissions": "{}",
    }


def _revoke_hierarchy():
    return {
        "current_pos": 100,
        "target_pos": 10,
        "admin_exists": True,
        "role_pos": 10,
        "role_is_system": False,
        "role_permissions": "{}",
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


def _create_body(confirm=None):
    return RoleCreate(
        name="helpdesk",
        description="Read-only support role",
        permissions={"admin.view": True},
        confirm_password=confirm,
    )


def _call_create(body, db=None):
    db = db if db is not None else _FakeDB()
    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ACTOR_ID),
        patch.object(
            routes, "_load_create_role_context", return_value=(50, False)
        ) as context,
        patch("src.api.get_db", return_value=db),
        patch(
            "src.core.admin.permissions.can_delegate_permissions",
            return_value=True,
        ),
        patch(
            "src.core.admin.permissions.validate_delegable_permissions",
            side_effect=lambda payload: payload,
        ),
        patch("src.core.admin.permissions.log_admin_action") as audit,
        patch.object(routes, "invalidate_privilege_caches"),
        patch.object(routes, "invalidate_admin_read_caches"),
        patch("src.utils.encryption.generate_snowflake_id", return_value=ROLE_ID),
    ):
        try:
            response = asyncio.run(routes.create_role(_request(), body))
            return response, None, db, context, audit
        except HTTPException as exc:
            return None, exc, db, context, audit


def _call_update(body, db=None, hierarchy=None):
    db = db if db is not None else _FakeDB()
    hierarchy = hierarchy if hierarchy is not None else _role_hierarchy()
    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ACTOR_ID),
        patch.object(routes, "_load_hierarchy", return_value=hierarchy) as hier,
        patch("src.api.get_db", return_value=db),
        patch("src.core.admin.permissions.log_admin_action") as audit,
        patch.object(routes, "invalidate_privilege_caches"),
        patch.object(routes, "invalidate_admin_read_caches"),
    ):
        try:
            response = asyncio.run(
                routes.update_role(
                    _request("PUT", f"/api/v1/admin/roles/{ROLE_ID}"),
                    ROLE_ID,
                    body,
                )
            )
            return response, None, db, hier, audit
        except HTTPException as exc:
            return None, exc, db, hier, audit


def _call_delete(body=None, db=None):
    db = db if db is not None else _FakeDB(fetch_one_result={"count": 0})
    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ACTOR_ID),
        patch.object(routes, "_load_hierarchy", return_value=_role_hierarchy()) as hier,
        patch("src.api.get_db", return_value=db),
        patch("src.core.admin.permissions.log_admin_action") as audit,
        patch.object(routes, "invalidate_privilege_caches"),
        patch.object(routes, "invalidate_admin_read_caches"),
    ):
        try:
            response = asyncio.run(
                routes.delete_role(
                    _request("DELETE", f"/api/v1/admin/roles/{ROLE_ID}"),
                    ROLE_ID,
                    body,
                )
            )
            return response, None, db, hier, audit
        except HTTPException as exc:
            return None, exc, db, hier, audit


def _call_revoke(body=None, db=None):
    db = (
        db
        if db is not None
        else _FakeDB(fetch_one_result={"admin_id": TARGET_ADMIN_ID})
    )
    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ACTOR_ID),
        patch.object(
            routes, "_load_hierarchy", return_value=_revoke_hierarchy()
        ) as hier,
        patch("src.api.get_db", return_value=db),
        patch("src.core.admin.permissions.log_admin_action") as audit,
        patch.object(routes, "invalidate_privilege_caches"),
        patch.object(routes, "invalidate_admin_read_caches"),
    ):
        try:
            response = asyncio.run(
                routes.revoke_role(
                    _request(
                        "DELETE",
                        f"/api/v1/admin/roles/{TARGET_ADMIN_ID}/{ROLE_ID}",
                    ),
                    TARGET_ADMIN_ID,
                    ROLE_ID,
                    body,
                )
            )
            return response, None, db, hier, audit
        except HTTPException as exc:
            return None, exc, db, hier, audit


class TestCreateRoleStepUp:
    def test_missing_confirmation_refuses_before_any_lookup(self):
        with _gate() as (budget, verify):
            _resp, exc, db, context, _audit = _call_create(_create_body())
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == UNIFORM_ERROR
        verify.assert_not_called()
        budget.assert_not_called()
        context.assert_not_called()
        assert db.fetched == [] and db.executed == []

    def test_empty_confirmation_refuses(self):
        with _gate():
            _resp, exc, db, context, _audit = _call_create(_create_body(confirm=""))
        assert exc is not None and exc.status_code == 401
        context.assert_not_called()
        assert db.executed == []

    def test_wrong_confirmation_is_bound_to_the_actor(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, db, context, _audit = _call_create(_create_body(confirm=SECRET))
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == UNIFORM_ERROR
        verify.assert_called_once()
        # Bound to the acting admin's account, never a target id.
        assert verify.call_args.args[1] == ACTOR_ID
        assert verify.call_args.args[2] == SECRET
        assert SECRET not in str(exc.detail)
        context.assert_not_called()
        assert db.executed == []

    def test_exhausted_budget_refuses_before_any_lookup(self):
        with _gate(budget_ok=False) as (budget, verify):
            _resp, exc, db, context, _audit = _call_create(_create_body(confirm=SECRET))
        assert exc is not None and exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        context.assert_not_called()
        assert db.executed == []

    def test_store_error_fails_closed(self):
        with _gate() as (_budget, verify):
            verify.side_effect = RuntimeError("store unavailable")
            _resp, exc, db, context, _audit = _call_create(_create_body(confirm=SECRET))
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == UNIFORM_ERROR
        context.assert_not_called()
        assert db.executed == []

    def test_valid_confirmation_creates_the_role_without_leaking_secret(self):
        with _gate() as (_budget, verify):
            response, exc, db, _context, audit = _call_create(
                _create_body(confirm=SECRET)
            )
        assert exc is None
        assert response.success is True
        verify.assert_called_once()
        assert verify.call_args.args[1] == ACTOR_ID
        assert verify.call_args.args[2] == SECRET
        assert any("INSERT INTO admin_roles" in sql for sql, _ in db.executed)
        assert SECRET not in str(audit.call_args_list)
        assert "confirm_password" not in str(audit.call_args_list)


class TestUpdateRoleStepUp:
    def test_missing_confirmation_refuses_before_the_hierarchy_read(self):
        with _gate() as (budget, verify):
            _resp, exc, db, hier, _audit = _call_update(RoleUpdate(description="x"))
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == UNIFORM_ERROR
        verify.assert_not_called()
        budget.assert_not_called()
        hier.assert_not_called()
        assert db.fetched == [] and db.executed == []

    def test_wrong_confirmation_refuses_without_writing(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, db, hier, _audit = _call_update(
                RoleUpdate(description="x", confirm_password=SECRET)
            )
        assert exc is not None and exc.status_code == 401
        assert verify.call_args.args[1] == ACTOR_ID
        hier.assert_not_called()
        assert db.executed == []

    def test_valid_confirmation_updates_the_role(self):
        with _gate() as (_budget, verify):
            response, exc, db, _hier, audit = _call_update(
                RoleUpdate(description="x", confirm_password=SECRET)
            )
        assert exc is None
        assert response.success is True
        assert verify.call_args.args[1] == ACTOR_ID
        assert any("UPDATE admin_roles" in sql for sql, _ in db.executed)
        assert db.committed is True
        assert SECRET not in str(audit.call_args_list)


class TestDeleteRoleStepUp:
    def test_missing_body_refuses_before_the_hierarchy_read(self):
        with _gate() as (budget, verify):
            _resp, exc, db, hier, _audit = _call_delete()
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == UNIFORM_ERROR
        verify.assert_not_called()
        budget.assert_not_called()
        hier.assert_not_called()
        assert db.fetched == [] and db.executed == []

    def test_wrong_confirmation_refuses_without_deleting(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, db, hier, _audit = _call_delete(
                RoleActionConfirm(confirm_password=SECRET)
            )
        assert exc is not None and exc.status_code == 401
        assert verify.call_args.args[1] == ACTOR_ID
        hier.assert_not_called()
        assert db.executed == []

    def test_valid_confirmation_deletes_the_role(self):
        with _gate() as (_budget, verify):
            response, exc, db, _hier, audit = _call_delete(
                RoleActionConfirm(confirm_password=SECRET)
            )
        assert exc is None
        assert response.success is True
        assert verify.call_args.args[1] == ACTOR_ID
        assert any("DELETE FROM admin_roles" in sql for sql, _ in db.executed)
        assert SECRET not in str(audit.call_args_list)


class TestRevokeRoleStepUp:
    def test_missing_body_refuses_before_the_hierarchy_read(self):
        with _gate() as (budget, verify):
            _resp, exc, db, hier, _audit = _call_revoke()
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == UNIFORM_ERROR
        verify.assert_not_called()
        budget.assert_not_called()
        hier.assert_not_called()
        assert db.fetched == [] and db.executed == []

    def test_wrong_confirmation_refuses_without_revoking(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, db, hier, _audit = _call_revoke(
                RoleActionConfirm(confirm_password=SECRET)
            )
        assert exc is not None and exc.status_code == 401
        # Actor-bound: the target admin/role ids never reach the verifier.
        assert verify.call_args.args[1] == ACTOR_ID
        assert verify.call_args.args[1] not in (TARGET_ADMIN_ID, ROLE_ID)
        hier.assert_not_called()
        assert db.executed == []

    def test_valid_confirmation_revokes_the_assignment(self):
        with _gate() as (_budget, verify):
            response, exc, db, _hier, audit = _call_revoke(
                RoleActionConfirm(confirm_password=SECRET)
            )
        assert exc is None
        assert response.success is True
        assert verify.call_args.args[1] == ACTOR_ID
        assert any(
            "DELETE FROM admin_role_assignments" in sql for sql, _ in db.executed
        )
        assert SECRET not in str(audit.call_args_list)
