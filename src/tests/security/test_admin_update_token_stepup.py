"""Admin access-token update (PATCH) needs a fresh-password step-up.

``PATCH /admin/security/access-tokens/{id}`` was the sibling token-lifecycle
route that skipped the fresh-password check its neighbours already enforce:
create and rotate (which mint a secret) and unrevoke require
``_require_admin_reauth``. Yet a single PATCH with a stolen admin session
plus ``admin.security.tokens`` could set ``scope_mode="none"`` (disabling
IP-scope enforcement) or ``clear_expiry=true`` (making the bearer secret
live forever), trivially bypassing the policy the gated create route set.
These tests drive the real gate in ``security.py`` (only the low-level
primitives are stubbed) and assert a missing, wrong, or throttled
confirmation is denied before ``auth.update_api_access_token`` runs, while
a valid one succeeds and the submitted secret never reaches the audit log.
"""

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

from src.api.schemas.admin import AccessTokenUpdateRequest
from src.api.schemas.common import SnowflakeIDParam

ADMIN_ID = 7331
TOKEN_ID = 42
SECRET = "correct horse battery staple"


def _build_request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "PATCH",
            "path": "/security/access-tokens/42",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


def _fake_token():
    return SimpleNamespace(
        id=TOKEN_ID,
        name="t",
        description=None,
        created_by=ADMIN_ID,
        created_at=1,
        first_used_at=None,
        last_used_at=None,
        last_used_ip_address=None,
        last_used_user_agent=None,
        last_used_path=None,
        expires_at=None,
        scope_mode="enforce",
        use_count_total=0,
        distinct_ip_count=0,
        denied_count_total=0,
        revoked=False,
        revoked_at=None,
        revoked_by=None,
    )


def _call_update(body):
    """Invoke the real route; return (response, exception, update_mock, audit)."""
    from src.api.routes.admin import security as routes

    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ADMIN_ID),
        patch.object(routes, "log_admin_mutation") as audit,
        patch(
            "src.core.auth.update_api_access_token", return_value=_fake_token()
        ) as update,
    ):
        try:
            response = asyncio.run(
                routes.update_access_token(
                    _build_request(), SnowflakeIDParam(TOKEN_ID), body
                )
            )
            return response, None, update, audit
        except HTTPException as exc:
            return None, exc, update, audit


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


def _weakening_body(confirm_password):
    # The policy-weakening shape a stolen session would use: disable IP
    # enforcement and clear expiry in one call.
    return AccessTokenUpdateRequest(
        scope_mode="none",
        clear_expiry=True,
        confirm_password=confirm_password,
    )


class TestUpdateTokenStepUp:
    def test_missing_confirmation_refuses_without_updating(self):
        with _gate() as (budget, verify):
            _resp, exc, update, _audit = _call_update(_weakening_body(None))
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        update.assert_not_called()

    def test_wrong_confirmation_refuses_without_updating(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, update, _audit = _call_update(_weakening_body(SECRET))
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_called_once()
        # Bound to the acting admin's account, not the token's.
        assert verify.call_args.args[1] == ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        assert SECRET not in str(exc.detail)
        update.assert_not_called()

    def test_exhausted_budget_refuses_without_updating(self):
        with _gate(budget_ok=False) as (budget, verify):
            _resp, exc, update, _audit = _call_update(_weakening_body(SECRET))
        assert exc is not None and exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        update.assert_not_called()

    def test_valid_confirmation_allows_update_without_leaking_secret(self):
        with _gate() as (_budget, verify):
            response, exc, update, audit = _call_update(_weakening_body(SECRET))
        assert exc is None
        assert response.id == str(TOKEN_ID)
        verify.assert_called_once()
        assert verify.call_args.args[1] == ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        update.assert_called_once()
        assert int(update.call_args.args[0]) == TOKEN_ID
        assert update.call_args.args[1] == ADMIN_ID
        # The submitted password must never reach an audit sink, and the
        # step-up field itself is not reported as a changed token field.
        audit_text = str(audit.call_args_list)
        assert SECRET not in audit_text
        assert "confirm_password" not in audit_text
