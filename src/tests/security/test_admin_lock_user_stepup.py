"""Admin lock-user (disabling another account) needs a password step-up.

``POST /admin/security/lock-user`` sets ``account_locked = 1`` (permanently
when no duration is given) and logs out every session of its target. That
disables the account at least as completely as force-logout, which already
requires a fresh-password step-up (see test_admin_force_logout_stepup.py);
lock-user was the sibling route in the same module that skipped the check,
so a stolen admin session plus ``admin.security.sessions`` was enough to
disable an account. These tests drive the real gate in ``security.py``
(only the low-level primitives are stubbed) and assert a missing, wrong or
throttled confirmation is denied before ``admin.lock_user`` runs, while a
valid one succeeds.
"""

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException

from src.api.schemas.admin import UserLockRequest

ADMIN_ID = 7331
TARGET_ID = 100
SECRET = "correct horse battery staple"


def _body(confirm_password):
    return UserLockRequest(
        user_id=str(TARGET_ID),
        duration_seconds=60,
        confirm_password=confirm_password,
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


def _call_lock_user(confirm_password):
    """Invoke the real route; return (response, exception, lock_mock)."""
    from src.api.routes.admin import security as routes

    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ADMIN_ID),
        patch.object(routes, "log_admin_mutation"),
        patch.object(
            routes, "_close_revoked_user_gateway_connections", new_callable=AsyncMock
        ),
        patch("src.core.admin.lock_user", return_value=True) as lock,
        patch("src.utils.system_alerts.record_system_alert"),
        patch("src.api.websocket.is_setup", return_value=False),
    ):
        try:
            response = asyncio.run(
                routes.admin_lock_user(
                    SimpleNamespace(client=None), _body(confirm_password)
                )
            )
            return response, None, lock
        except HTTPException as exc:
            return None, exc, lock


class TestLockUserStepUp:
    def test_missing_confirmation_refuses_without_locking(self):
        with _gate(db=_HierarchyDB()) as (_db, budget, verify):
            _resp, exc, lock = _call_lock_user(None)
        assert exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        lock.assert_not_called()

    def test_wrong_confirmation_refuses_without_locking(self):
        with _gate(
            password_result=(False, None, "Incorrect current password"),
            db=_HierarchyDB(),
        ) as (_db, _budget, verify):
            _resp, exc, lock = _call_lock_user(SECRET)
        assert exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_called_once()
        # Bound to the acting admin's account, not the target's.
        assert verify.call_args.args[1] == ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        lock.assert_not_called()

    def test_exhausted_budget_refuses_without_locking(self):
        with _gate(budget_ok=False, db=_HierarchyDB()) as (_db, budget, verify):
            _resp, exc, lock = _call_lock_user(SECRET)
        assert exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        lock.assert_not_called()

    def test_valid_confirmation_allows_lock(self):
        with _gate(db=_HierarchyDB()) as (_db, _budget, verify):
            response, exc, lock = _call_lock_user(SECRET)
        assert exc is None
        assert response.success is True
        verify.assert_called_once()
        assert verify.call_args.args[1] == ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        lock.assert_called_once_with(TARGET_ID, 60)
