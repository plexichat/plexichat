"""Admin revoke-token (disabling a bearer secret) needs a step-up.

``POST /admin/security/access-tokens/{id}/revoke`` disables a token --
and every system depending on it -- exactly like lock-user/force-logout
disable an account. It was the lone remaining token-lifecycle mutation
in ``security.py`` that skipped the fresh-password check its siblings
enforce: create/rotate/update, scope add/remove, and unrevoke (revoke's
direct inverse) all require ``_require_admin_reauth``. A stolen admin
session plus ``admin.security.tokens`` was therefore enough to
mass-kill production credentials without knowing the admin password.
These tests drive the real gate (only the low-level primitives are
stubbed) and assert a missing, absent, wrong, or throttled confirmation
is denied before ``auth.revoke_api_access_token`` runs, while a valid
one succeeds and the secret never reaches the audit log.
"""

import asyncio
from contextlib import contextmanager
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

from src.api.schemas.admin import AccessTokenRevokeRequest
from src.api.schemas.common import SnowflakeIDParam

ADMIN_ID = 7331
TOKEN_ID = 42
SECRET = "correct horse battery staple"


def _build_request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/security/access-tokens/42/revoke",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


def _call_revoke(body):
    """Invoke the real route; return (response, exception, mocks)."""
    from src.api.routes.admin import security as routes

    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ADMIN_ID),
        patch.object(routes, "log_admin_mutation") as audit,
        patch("src.utils.system_alerts.record_system_alert"),
        patch("src.core.auth.revoke_api_access_token", return_value=True) as revoke,
    ):
        try:
            response = asyncio.run(
                routes.revoke_access_token(
                    _build_request(), SnowflakeIDParam(TOKEN_ID), body
                )
            )
            return response, None, revoke, audit
        except HTTPException as exc:
            return None, exc, revoke, audit


@contextmanager
def _gate(password_result=(True, {"username": "admin"}, ""), budget_ok=True):
    """Stub only the primitives the gate reuses; keep the gate itself real."""
    with (
        patch("src.api.get_db", return_value=object()),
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


class TestRevokeTokenStepUp:
    def test_missing_confirmation_refuses_without_revoking(self):
        with _gate() as (budget, verify):
            _resp, exc, revoke, _audit = _call_revoke(
                AccessTokenRevokeRequest(confirm_password=None)
            )
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        revoke.assert_not_called()

    def test_absent_body_refuses_without_revoking(self):
        # Older clients post no body at all; they must get the uniform 401
        # step-up error, not a 422 and never a successful revoke.
        with _gate() as (budget, verify):
            _resp, exc, revoke, _audit = _call_revoke(None)
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        revoke.assert_not_called()

    def test_wrong_confirmation_refuses_without_revoking(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, revoke, _audit = _call_revoke(
                AccessTokenRevokeRequest(confirm_password=SECRET)
            )
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_called_once()
        # Bound to the acting admin's account, not the token's.
        assert verify.call_args.args[1] == ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        assert SECRET not in str(exc.detail)
        revoke.assert_not_called()

    def test_exhausted_budget_refuses_without_revoking(self):
        with _gate(budget_ok=False) as (budget, verify):
            _resp, exc, revoke, _audit = _call_revoke(
                AccessTokenRevokeRequest(confirm_password=SECRET)
            )
        assert exc is not None and exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        revoke.assert_not_called()

    def test_valid_confirmation_allows_revoke_without_leaking_secret(self):
        with _gate() as (_budget, verify):
            response, exc, revoke, audit = _call_revoke(
                AccessTokenRevokeRequest(confirm_password=SECRET)
            )
        assert exc is None
        assert response.success is True
        verify.assert_called_once()
        assert verify.call_args.args[1] == ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        revoke.assert_called_once()
        assert int(revoke.call_args.args[0]) == TOKEN_ID
        assert revoke.call_args.args[1] == ADMIN_ID
        assert SECRET not in str(audit.call_args_list)
        assert "confirm_password" not in str(audit.call_args_list)
