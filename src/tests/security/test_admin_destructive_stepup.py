"""Destructive admin-account routes require a fresh-password step-up.

``POST /admin/auth/force-password-change/{id}`` resets another admin's
credential and revokes its sessions, ``DELETE /admin/admin-users/{id}`` erases an
admin's authority and credentials, and ``POST /admin/admin-users/{id}/toggle-status``
locks the account and revokes its sessions (or restores access). All three are
privileged mutations that a stolen admin session holding only ``admin.edit``
must not perform alone -- the same reasoning that gates ``/admin/roles/assign``
and the update/create admin-user paths.

These tests drive the real routes and the real ``_require_admin_reauth`` gate
(only the low-level password primitives are stubbed) and assert that a missing,
wrong, throttled or failing confirmation is denied before any hierarchy/service
lookup or write, while a valid one proceeds and is bound to the acting admin
(not the target).
"""

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.api.routes.admin import auth as admin_auth
from src.api.routes.admin.users import admin_users as au
from src.api.routes.admin.users.base import AdminUsersRouterBase
from src.api.schemas.admin import AdminForcePasswordChangeRequest
from src.core.admin import permissions as perm_core

pytestmark = [pytest.mark.security, pytest.mark.unit]

ACTOR_ID = 7331
TARGET_ADMIN_ID = 42
SECRET = "correct horse battery staple"
UNIFORM_ERROR = "Step-up authentication required"


class _Cursor:
    rowcount = 1


class _TxnDB:
    """Minimal DB double with transaction control for the toggle path."""

    def __init__(self):
        self.executed = []
        self.committed = False
        self.rolled_back = False

    def execute(self, sql, params=()):
        self.executed.append((" ".join(str(sql).split()), tuple(params or ())))
        return _Cursor()

    def begin_transaction(self):
        pass

    def commit(self):
        self.committed = True

    def rollback(self):
        self.rolled_back = True


class _Router(au.AdminUsersMixin, AdminUsersRouterBase):
    pass


def _hierarchy():
    return {
        "target_exists": True,
        "current_pos": 100,
        "target_pos": 10,
        "account_locked": 0,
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


def _call_force(body, raw_target=str(TARGET_ADMIN_ID), db=None):
    db = db if db is not None else object()
    calls = []

    def _spy(*, acting_admin_id, target_admin_id, client_ip):
        calls.append((acting_admin_id, target_admin_id, client_ip))
        return True, "Password change forced"

    with (
        patch.object(admin_auth, "check_host_restriction"),
        patch.object(admin_auth, "require_admin_permission", return_value=ACTOR_ID),
        patch("src.api.get_db", return_value=db),
        patch("src.core.admin.force_password_change", _spy),
        patch("src.utils.net.get_client_ip", return_value="127.0.0.1"),
    ):
        try:
            response = asyncio.run(
                admin_auth.admin_force_password_change(object(), raw_target, body)
            )
            return response, None, calls
        except Exception as exc:  # HTTPException from the route
            return None, exc, calls


def _call_delete(body=None, db=None):
    db = db if db is not None else _TxnDB()
    approvals = []

    def _approve(action, **kwargs):
        approvals.append((action, kwargs))
        return None

    with (
        patch.object(au, "check_host_restriction"),
        patch.object(au, "require_admin_permission", return_value=ACTOR_ID),
        patch.object(au, "_load_admin_hierarchy", return_value=_hierarchy()) as hier,
        patch.object(au, "_can_manage_admin_at", return_value=True),
        patch.object(au, "_assert_hierarchy_at_write"),
        patch.object(au, "require_approved_request", _approve),
        patch.object(au, "invalidate_privilege_caches"),
        patch.object(perm_core, "log_admin_action"),
        patch("src.api.get_db", return_value=db),
    ):
        try:
            response = asyncio.run(
                _Router().delete_admin_user(
                    SimpleNamespace(client=None), str(TARGET_ADMIN_ID), body
                )
            )
            return response, None, db, hier, approvals
        except Exception as exc:  # HTTPException from the route
            return None, exc, db, hier, approvals


def _call_toggle(body=None, db=None):
    db = db if db is not None else _TxnDB()
    with (
        patch.object(au, "check_host_restriction"),
        patch.object(au, "require_admin_permission", return_value=ACTOR_ID),
        patch.object(au, "_load_admin_hierarchy", return_value=_hierarchy()) as hier,
        patch.object(au, "_can_manage_admin_at", return_value=True),
        patch.object(au, "invalidate_privilege_caches"),
        patch.object(perm_core, "log_admin_action"),
        patch("src.api.get_db", return_value=db),
        patch("src.api.websocket.is_setup", return_value=False),
    ):
        try:
            response = asyncio.run(
                _Router().toggle_admin_user_status(
                    SimpleNamespace(client=None), str(TARGET_ADMIN_ID), body
                )
            )
            return response, None, db, hier
        except Exception as exc:  # HTTPException from the route
            return None, exc, db, hier


def _confirm():
    return au.AdminUserActionConfirm(confirm_password=SECRET)


class TestForcePasswordChangeStepUp:
    def test_missing_body_refuses_before_service_lookup(self):
        with _gate() as (budget, verify):
            _resp, exc, calls = _call_force(None)
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == UNIFORM_ERROR
        verify.assert_not_called()
        budget.assert_not_called()
        assert calls == []

    def test_empty_confirmation_refuses(self):
        with _gate():
            _resp, exc, calls = _call_force(AdminForcePasswordChangeRequest())
        assert exc is not None and exc.status_code == 401
        assert calls == []

    def test_wrong_confirmation_is_bound_to_the_actor(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, calls = _call_force(
                AdminForcePasswordChangeRequest(confirm_password=SECRET)
            )
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == UNIFORM_ERROR
        assert verify.call_args.args[1] == ACTOR_ID
        assert verify.call_args.args[1] != TARGET_ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        assert SECRET not in str(exc.detail)
        assert calls == []

    def test_exhausted_budget_is_429_without_service_lookup(self):
        with _gate(budget_ok=False) as (budget, verify):
            _resp, exc, calls = _call_force(
                AdminForcePasswordChangeRequest(confirm_password=SECRET)
            )
        assert exc is not None and exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        assert calls == []

    def test_store_error_fails_closed(self):
        with _gate() as (_budget, verify):
            verify.side_effect = RuntimeError("store unavailable")
            _resp, exc, calls = _call_force(
                AdminForcePasswordChangeRequest(confirm_password=SECRET)
            )
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == UNIFORM_ERROR
        assert calls == []

    def test_invalid_target_id_keeps_400_before_the_gate(self):
        with _gate() as (_budget, verify):
            _resp, exc, calls = _call_force(
                AdminForcePasswordChangeRequest(confirm_password=SECRET),
                raw_target="1_2",
            )
        assert exc is not None and exc.status_code == 400
        verify.assert_not_called()
        assert calls == []

    def test_valid_confirmation_forces_the_change_without_leaking_secret(self):
        with _gate() as (_budget, verify):
            response, exc, calls = _call_force(
                AdminForcePasswordChangeRequest(confirm_password=SECRET)
            )
        assert exc is None
        assert response.success is True
        assert verify.call_args.args[1] == ACTOR_ID
        assert calls == [(ACTOR_ID, TARGET_ADMIN_ID, "127.0.0.1")]
        assert SECRET not in str(calls)


class TestAdminDeleteStepUp:
    def test_missing_confirmation_refuses_before_hierarchy_lookup(self):
        with _gate() as (budget, verify):
            _resp, exc, db, hier, approvals = _call_delete()
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == UNIFORM_ERROR
        verify.assert_not_called()
        budget.assert_not_called()
        hier.assert_not_called()
        assert approvals == []
        assert db.executed == []

    def test_wrong_confirmation_is_bound_to_the_actor_and_deletes_nothing(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, db, hier, _approvals = _call_delete(_confirm())
        assert exc is not None and exc.status_code == 401
        assert verify.call_args.args[1] == ACTOR_ID
        assert verify.call_args.args[2] == SECRET
        assert SECRET not in str(exc.detail)
        hier.assert_not_called()
        assert db.executed == []

    def test_valid_confirmation_reaches_the_approval_gate_and_deletes(self):
        with _gate() as (_budget, _verify):
            response, exc, db, hier, approvals = _call_delete(_confirm())
        assert exc is None
        assert response.success is True
        hier.assert_called_once()
        # Step-up proves *who* asks; the approval still binds *what* is deleted
        # to the exact target and acting admin.
        assert approvals == [
            ("users.delete", {"target_context": (TARGET_ADMIN_ID, ACTOR_ID)})
        ]
        deletes = [sql for sql, _ in db.executed if sql.startswith("DELETE")]
        assert len(deletes) == 4


class TestAdminToggleStatusStepUp:
    def test_missing_confirmation_refuses_before_hierarchy_lookup(self):
        with _gate() as (budget, verify):
            _resp, exc, db, hier = _call_toggle()
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == UNIFORM_ERROR
        verify.assert_not_called()
        budget.assert_not_called()
        hier.assert_not_called()
        assert db.executed == []

    def test_wrong_confirmation_is_bound_to_the_actor_and_toggles_nothing(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, db, hier = _call_toggle(_confirm())
        assert exc is not None and exc.status_code == 401
        assert verify.call_args.args[1] == ACTOR_ID
        assert verify.call_args.args[2] == SECRET
        hier.assert_not_called()
        assert db.executed == []

    def test_exhausted_budget_is_429_without_hierarchy_lookup(self):
        with _gate(budget_ok=False):
            _resp, exc, db, hier = _call_toggle(_confirm())
        assert exc is not None and exc.status_code == 429
        hier.assert_not_called()
        assert db.executed == []

    def test_valid_confirmation_toggles_and_revokes_sessions(self):
        with _gate() as (_budget, _verify):
            response, exc, db, hier = _call_toggle(_confirm())
        assert exc is None
        assert response.success is True
        hier.assert_called_once()
        assert db.committed is True
        assert any(
            sql.startswith("UPDATE auth_users SET account_locked")
            for sql, _ in db.executed
        )
        assert any(
            sql.startswith("DELETE FROM admin_sessions") for sql, _ in db.executed
        )
