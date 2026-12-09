"""Admin unlock-user (re-enabling an account) needs a password step-up.

``POST /admin/security/unlock-user`` clears ``account_locked`` -- the exact
inverse of lock-user, which already requires a fresh-password step-up (see
test_admin_lock_user_stepup.py). Unlock was the sibling route in the same
module that skipped the check, so a stolen admin session plus
``admin.security.sessions`` was enough to undo a lock a higher-position admin
had placed, re-enabling a compromised or abusive account. These tests drive
the real gate in ``security.py`` (only the low-level primitives are stubbed)
and assert a missing or wrong confirmation is denied before
``admin.unlock_user`` runs, while a valid one succeeds.
"""

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace

from fastapi import HTTPException
from unittest.mock import patch

from src.api.schemas.admin import ForceLogoutRequest

ADMIN_ID = 7331
TARGET_ID = 100
SECRET = "correct horse battery staple"


def _body(confirm_password):
    return ForceLogoutRequest(user_id=str(TARGET_ID), confirm_password=confirm_password)


class _HierarchyDB:
    """Target resolves to an ordinary user, so hierarchy checks are inert."""

    def fetch_one(self, sql, params=()):
        return {
            "target_exists": False,
            "current_pos": 0,
            "target_pos": 0,
            "account_locked": 1,
        }


@contextmanager
def _gate(password_result=(True, {"username": "admin"}, ""), budget_ok=True):
    """Stub only the primitives the gate reuses; keep the gate itself real."""
    with (
        patch("src.api.get_db", return_value=_HierarchyDB()),
        patch(
            "src.core.admin.auth.helpers._check_admin_password_budget",
            return_value=budget_ok,
        ) as budget,
        patch(
            "src.core.admin.auth.helpers._verify_admin_password",
            return_value=password_result,
        ) as verify,
    ):
        yield budget, verify


def _call_unlock_user(confirm_password):
    """Invoke the real route; return (response, exception, unlock_mock)."""
    from src.api.routes.admin import security as routes

    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ADMIN_ID),
        patch.object(routes, "log_admin_mutation"),
        patch("src.core.admin.unlock_user", return_value=True) as unlock,
    ):
        try:
            response = asyncio.run(
                routes.admin_unlock_user(
                    SimpleNamespace(client=None), _body(confirm_password)
                )
            )
            return response, None, unlock
        except HTTPException as exc:
            return None, exc, unlock


class TestUnlockUserStepUp:
    def test_missing_confirmation_refuses_without_unlocking(self):
        with _gate() as (budget, verify):
            _resp, exc, unlock = _call_unlock_user(None)
        assert exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        unlock.assert_not_called()

    def test_wrong_confirmation_refuses_without_unlocking(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, unlock = _call_unlock_user(SECRET)
        assert exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_called_once()
        # Bound to the acting admin's account, not the target's.
        assert verify.call_args.args[1] == ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        unlock.assert_not_called()

    def test_exhausted_budget_refuses_without_unlocking(self):
        with _gate(budget_ok=False) as (budget, verify):
            _resp, exc, unlock = _call_unlock_user(SECRET)
        assert exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        unlock.assert_not_called()

    def test_valid_confirmation_allows_unlock(self):
        with _gate() as (_budget, verify):
            response, exc, unlock = _call_unlock_user(SECRET)
        assert exc is None
        assert response.success is True
        verify.assert_called_once()
        assert verify.call_args.args[1] == ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        unlock.assert_called_once_with(TARGET_ID)
