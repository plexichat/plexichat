"""Admin unrevoke-token (resurrecting a revoked secret) needs a step-up.

``POST /admin/security/access-tokens/{id}/unrevoke`` clears ``revoked`` and
restores the exact bearer secret a prior revocation disabled -- often
precisely because that secret had leaked. It was the sibling token-lifecycle
route that skipped the fresh-password check its neighbours already enforce:
create and rotate (which mint a secret) require ``_require_admin_reauth``,
as does unlock-user (the inverse of lock-user). A stolen admin session plus
``admin.security.tokens`` was therefore enough to resurrect a revoked --
possibly compromised -- credential. These tests drive the real gate in
``security.py`` (only the low-level primitives are stubbed) and assert a
missing, absent, wrong, or throttled confirmation is denied before
``auth.unrevoke_api_access_token`` runs, while a valid one succeeds.
"""

import asyncio
from contextlib import contextmanager
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

from src.api.schemas.admin import AccessTokenUnrevokeRequest
from src.api.schemas.common import SnowflakeIDParam

ADMIN_ID = 7331
TOKEN_ID = 42
SECRET = "correct horse battery staple"


def _build_request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/security/access-tokens/42/unrevoke",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


def _call_unrevoke(body):
    """Invoke the real route; return (response, exception, unrevoke_mock)."""
    from src.api.routes.admin import security as routes

    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ADMIN_ID),
        patch.object(routes, "log_admin_mutation"),
        patch("src.utils.system_alerts.record_system_alert"),
        patch(
            "src.core.auth.unrevoke_api_access_token", return_value=True
        ) as unrevoke,
    ):
        try:
            response = asyncio.run(
                routes.unrevoke_access_token(
                    _build_request(), SnowflakeIDParam(TOKEN_ID), body
                )
            )
            return response, None, unrevoke
        except HTTPException as exc:
            return None, exc, unrevoke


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


class TestUnrevokeTokenStepUp:
    def test_missing_confirmation_refuses_without_unrevoking(self):
        with _gate() as (budget, verify):
            _resp, exc, unrevoke = _call_unrevoke(
                AccessTokenUnrevokeRequest(confirm_password=None)
            )
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        unrevoke.assert_not_called()

    def test_absent_body_refuses_without_unrevoking(self):
        # Older clients post no body at all; they must get the uniform 401
        # step-up error, not a 422 and never a successful unrevoke.
        with _gate() as (budget, verify):
            _resp, exc, unrevoke = _call_unrevoke(None)
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        unrevoke.assert_not_called()

    def test_wrong_confirmation_refuses_without_unrevoking(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, unrevoke = _call_unrevoke(
                AccessTokenUnrevokeRequest(confirm_password=SECRET)
            )
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_called_once()
        # Bound to the acting admin's account, not the token's.
        assert verify.call_args.args[1] == ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        assert SECRET not in str(exc.detail)
        unrevoke.assert_not_called()

    def test_exhausted_budget_refuses_without_unrevoking(self):
        with _gate(budget_ok=False) as (budget, verify):
            _resp, exc, unrevoke = _call_unrevoke(
                AccessTokenUnrevokeRequest(confirm_password=SECRET)
            )
        assert exc is not None and exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        unrevoke.assert_not_called()

    def test_valid_confirmation_allows_unrevoke(self):
        with _gate() as (_budget, verify):
            response, exc, unrevoke = _call_unrevoke(
                AccessTokenUnrevokeRequest(confirm_password=SECRET)
            )
        assert exc is None
        assert response.success is True
        verify.assert_called_once()
        assert verify.call_args.args[1] == ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        unrevoke.assert_called_once()
        assert int(unrevoke.call_args.args[0]) == TOKEN_ID
        assert unrevoke.call_args.args[1] == ADMIN_ID
