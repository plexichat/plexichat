"""Admin force-logout (session revocation of another account) needs a step-up.

``POST /admin/security/force-logout`` revokes every session of its target via
``auth.logout_all``. A valid admin session plus ``admin.security.sessions`` is
not sufficient: anyone holding a stolen session could disable another account.
The sibling secret-minting actions in the same module (access-token create and
rotate) already require a fresh-password step-up. These tests drive the real
gate in ``security.py`` (only the low-level primitives are stubbed) and assert
a missing, wrong/stale, throttled or errored confirmation is denied before any
session is revoked, while a valid one succeeds.
"""

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from fastapi import HTTPException

from src.api.schemas.admin import ForceLogoutRequest

ADMIN_ID = 7331
TARGET_ID = 100
SECRET = "correct horse battery staple"


def _body(confirm_password):
    return ForceLogoutRequest(
        user_id=str(TARGET_ID), confirm_password=confirm_password
    )


class _HierarchyDB:
    """Target resolves to an ordinary user, so hierarchy checks are inert."""

    def fetch_one(self, sql, params=()):
        return {
            "target_exists": False,
            "current_pos": 0,
            "target_pos": 0,
            "account_locked": 0,
        }


@contextmanager
def _gate(password_result=(True, {"username": "admin"}, ""), budget_ok=True, db=None):
    """Stub only the primitives the gate reuses; keep the gate itself real."""
    db_value = None if db is False else (object() if db is None else db)
    with (
        patch("src.api.get_db", return_value=db_value) as dbmock,
        patch(
            "src.core.admin.auth.helpers._check_admin_password_budget",
            return_value=budget_ok,
        ) as budget,
        patch(
            "src.core.admin.auth.helpers._verify_admin_password",
            return_value=password_result,
        ) as verify,
    ):
        yield dbmock, budget, verify


def _call_force_logout(confirm_password):
    """Invoke the real route; return (response, exception, logout_mock)."""
    from src.api.routes.admin import security as routes

    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ADMIN_ID),
        patch.object(routes, "log_admin_mutation"),
        patch.object(
            routes, "_close_revoked_user_gateway_connections", new_callable=AsyncMock
        ),
        patch("src.core.auth.logout_all", return_value=1) as logout,
        patch("src.utils.system_alerts.record_system_alert"),
        patch("src.api.websocket.is_setup", return_value=False),
    ):
        try:
            response = asyncio.run(
                routes.force_logout(
                    SimpleNamespace(client=None), _body(confirm_password)
                )
            )
            return response, None, logout
        except HTTPException as exc:
            return None, exc, logout


class TestForceLogoutStepUp:
    def test_missing_confirmation_refuses_without_revoking(self):
        with _gate() as (_db, budget, verify):
            _resp, exc, logout = _call_force_logout(None)
        assert exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        logout.assert_not_called()

    def test_wrong_confirmation_refuses_without_revoking(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _db,
            _budget,
            verify,
        ):
            _resp, exc, logout = _call_force_logout(SECRET)
        assert exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_called_once()
        assert verify.call_args.args[2] == SECRET
        logout.assert_not_called()

    def test_exhausted_budget_refuses_without_revoking(self):
        with _gate(budget_ok=False) as (_db, budget, verify):
            _resp, exc, logout = _call_force_logout(SECRET)
        assert exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        logout.assert_not_called()

    def test_database_unavailable_fails_closed(self):
        with _gate(db=False) as (_db, _budget, verify):
            _resp, exc, logout = _call_force_logout(SECRET)
        assert exc.status_code == 401
        verify.assert_not_called()
        logout.assert_not_called()

    def test_store_error_fails_closed_without_leaking_secret(self):
        boom = RuntimeError("verify failed for " + SECRET)
        with (
            patch("src.api.get_db", return_value=object()),
            patch(
                "src.core.admin.auth.helpers._check_admin_password_budget",
                return_value=True,
            ),
            patch(
                "src.core.admin.auth.helpers._verify_admin_password",
                side_effect=boom,
            ),
        ):
            _resp, exc, logout = _call_force_logout(SECRET)
        assert exc.status_code == 401
        assert SECRET not in str(exc.detail)
        logout.assert_not_called()

    def test_valid_confirmation_allows_revocation(self):
        with _gate(db=_HierarchyDB()) as (_db, _budget, verify):
            response, exc, logout = _call_force_logout(SECRET)
        assert exc is None
        assert response.success is True
        verify.assert_called_once()
        assert verify.call_args.args[2] == SECRET
        logout.assert_called_once()
