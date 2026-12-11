"""Admin access-token scope mutations need a fresh-password step-up.

The PATCH step-up (``test_admin_update_token_stepup.py``) closed the
``scope_mode="none"`` bypass, but the sibling scope routes skipped the
fresh-password check entirely:

* ``POST /admin/security/access-tokens/{id}/scopes`` -- adding a broad
  CIDR (or the caller's own IP) to an enforce-mode token widens where
  its bearer secret may be used from.
* ``DELETE /admin/security/access-tokens/{id}/scopes/{scope_id}`` --
  removing the last scope rule leaves the token scopeless, and the
  verifier only denies on scope mismatch when scopes exist, so this
  alone disables IP enforcement exactly like ``scope_mode="none"``.

These tests drive the real gates in ``security.py`` (only the low-level
password primitives are stubbed) and assert a missing, wrong, or
throttled confirmation is denied before the core scope write runs,
while a valid one succeeds and the submitted secret never reaches the
audit log.
"""

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

from src.api.schemas.admin import (
    AccessTokenScopeCreateRequest,
    AccessTokenScopeRemoveRequest,
)
from src.api.schemas.common import SnowflakeIDParam

ADMIN_ID = 7331
TOKEN_ID = 42
SCOPE_ID = 7
SECRET = "correct horse battery staple"


def _build_request(method: str, path: str) -> Request:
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


def _call_add(body):
    from src.api.routes.admin import security as routes

    fake_scope = {
        "id": SCOPE_ID,
        "token_id": TOKEN_ID,
        "scope_type": body.scope_type,
        "value": body.value,
        "created_by": ADMIN_ID,
        "created_at": 1,
    }
    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ADMIN_ID),
        patch.object(routes, "log_admin_mutation") as audit,
        patch(
            "src.core.auth.add_api_access_token_scope", return_value=fake_scope
        ) as add,
    ):
        try:
            response = asyncio.run(
                routes.add_access_token_scope(
                    _build_request("POST", "/security/access-tokens/42/scopes"),
                    SnowflakeIDParam(TOKEN_ID),
                    body,
                )
            )
            return response, None, add, audit
        except HTTPException as exc:
            return None, exc, add, audit


def _call_remove(body):
    from src.api.routes.admin import security as routes

    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ADMIN_ID),
        patch.object(routes, "log_admin_mutation") as audit,
        patch(
            "src.core.auth.remove_api_access_token_scope", return_value=True
        ) as remove,
    ):
        try:
            response = asyncio.run(
                routes.remove_access_token_scope(
                    _build_request(
                        "DELETE", "/security/access-tokens/42/scopes/7"
                    ),
                    SnowflakeIDParam(TOKEN_ID),
                    SnowflakeIDParam(SCOPE_ID),
                    body,
                )
            )
            return response, None, remove, audit
        except HTTPException as exc:
            return None, exc, remove, audit


def _add_body(confirm_password):
    # The policy-weakening shape: allow the token from anywhere.
    return AccessTokenScopeCreateRequest(
        scope_type="cidr", value="0.0.0.0/0", confirm_password=confirm_password
    )


def _remove_body(confirm_password):
    if confirm_password is None:
        return None  # older clients send no DELETE body at all
    return AccessTokenScopeRemoveRequest(confirm_password=confirm_password)


class TestAddScopeStepUp:
    def test_missing_confirmation_refuses_without_adding(self):
        with _gate() as (budget, verify):
            _resp, exc, add, _audit = _call_add(_add_body(None))
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        add.assert_not_called()

    def test_wrong_confirmation_refuses_without_adding(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, add, _audit = _call_add(_add_body(SECRET))
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_called_once()
        assert verify.call_args.args[1] == ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        assert SECRET not in str(exc.detail)
        add.assert_not_called()

    def test_exhausted_budget_refuses_without_adding(self):
        with _gate(budget_ok=False) as (budget, verify):
            _resp, exc, add, _audit = _call_add(_add_body(SECRET))
        assert exc is not None and exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        add.assert_not_called()

    def test_valid_confirmation_allows_add_without_leaking_secret(self):
        with _gate() as (_budget, verify):
            response, exc, add, audit = _call_add(_add_body(SECRET))
        assert exc is None
        assert response.id == str(SCOPE_ID)
        verify.assert_called_once()
        assert verify.call_args.args[1] == ADMIN_ID
        add.assert_called_once()
        assert SECRET not in str(audit.call_args_list)
        assert "confirm_password" not in str(audit.call_args_list)


class TestRemoveScopeStepUp:
    def test_missing_body_refuses_without_removing(self):
        with _gate() as (budget, verify):
            _resp, exc, remove, _audit = _call_remove(_remove_body(None))
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        remove.assert_not_called()

    def test_missing_confirmation_refuses_without_removing(self):
        with _gate() as (_budget, verify):
            _resp, exc, remove, _audit = _call_remove(_remove_body(""))
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        remove.assert_not_called()

    def test_wrong_confirmation_refuses_without_removing(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _budget,
            verify,
        ):
            _resp, exc, remove, _audit = _call_remove(_remove_body(SECRET))
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_called_once()
        assert verify.call_args.args[1] == ADMIN_ID
        assert verify.call_args.args[2] == SECRET
        assert SECRET not in str(exc.detail)
        remove.assert_not_called()

    def test_exhausted_budget_refuses_without_removing(self):
        with _gate(budget_ok=False) as (budget, verify):
            _resp, exc, remove, _audit = _call_remove(_remove_body(SECRET))
        assert exc is not None and exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        remove.assert_not_called()

    def test_valid_confirmation_allows_remove_without_leaking_secret(self):
        with _gate() as (_budget, verify):
            response, exc, remove, audit = _call_remove(_remove_body(SECRET))
        assert exc is None
        assert response.success is True
        verify.assert_called_once()
        assert verify.call_args.args[1] == ADMIN_ID
        remove.assert_called_once()
        assert int(remove.call_args.args[0]) == TOKEN_ID
        assert int(remove.call_args.args[1]) == SCOPE_ID
        assert SECRET not in str(audit.call_args_list)
        assert "confirm_password" not in str(audit.call_args_list)
