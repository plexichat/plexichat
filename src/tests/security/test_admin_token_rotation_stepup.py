"""API access-token rotation requires a fresh password step-up.

Rotating an access token mints a *new bearer secret* and returns it to the
caller, so a valid admin session + scope is not sufficient: anyone holding a
stolen session could rotate a token and exfiltrate the replacement secret.
This suite drives the real gate in ``security.py`` (the lower-level admin-auth
primitives are stubbed, not the gate itself) and asserts fail-closed behavior
for missing / wrong / throttled / errored confirmations and success for a
valid one. No confirmation secret is ever echoed in an error detail.
"""

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from src.api.schemas.admin import AccessTokenCreateRequest, AccessTokenRotateRequest
from src.api.schemas.common import SnowflakeIDParam

ADMIN_ID = 7331
TOKEN_ID = 42
SECRET = "correct horse battery staple"


def _build_request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/security/access-tokens/42/rotate",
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
        token="server-generated-replacement-secret",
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
        scope_mode="none",
        use_count_total=0,
        distinct_ip_count=0,
        denied_count_total=0,
        revoked=False,
        revoked_at=None,
        revoked_by=None,
    )


def _call_rotate(confirm_password):
    """Invoke the real route; return (response, exception, rotate_mock)."""
    from src.api.routes.admin import security as security_routes

    body = AccessTokenRotateRequest(token=None, confirm_password=confirm_password)
    with (
        patch.object(security_routes, "check_host_restriction"),
        patch.object(
            security_routes, "require_admin_permission", return_value=ADMIN_ID
        ),
        patch.object(security_routes, "log_admin_mutation"),
        patch("src.utils.system_alerts.record_system_alert"),
        patch(
            "src.core.auth.rotate_api_access_token", return_value=_fake_token()
        ) as rotate,
    ):
        try:
            response = asyncio.run(
                security_routes.rotate_access_token(
                    _build_request(), SnowflakeIDParam(TOKEN_ID), body
                )
            )
            return response, None, rotate
        except HTTPException as exc:
            return None, exc, rotate


@contextmanager
def _gate(password_result=(True, {"username": "admin"}, ""), budget_ok=True, db=None):
    """Stub only the primitives the gate reuses; keep the gate itself real."""
    db_value = None if db is False else (object() if db is None else db)
    with (
        patch("src.api.get_db", return_value=db_value) as db_mock,
        patch(
            "src.core.admin.auth.helpers._check_admin_password_budget",
            return_value=budget_ok,
        ) as budget,
        patch(
            "src.core.admin.auth.helpers._verify_admin_password",
            return_value=password_result,
        ) as verify,
    ):
        yield db_mock, budget, verify


class TestTokenRotationStepUp:
    def test_missing_confirmation_refuses_without_rotating(self):
        with _gate() as (_db, budget, verify):
            _resp, exc, rotate = _call_rotate(None)
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        rotate.assert_not_called()

    def test_wrong_confirmation_refuses_without_rotating(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _db,
            _budget,
            verify,
        ):
            _resp, exc, rotate = _call_rotate(SECRET)
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_called_once()
        assert verify.call_args.args[2] == SECRET
        rotate.assert_not_called()

    def test_exhausted_budget_refuses_without_rotating(self):
        with _gate(budget_ok=False) as (_db, budget, verify):
            _resp, exc, rotate = _call_rotate(SECRET)
        assert exc is not None and exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        rotate.assert_not_called()

    def test_database_unavailable_fails_closed(self):
        with _gate(db=False) as (_db, _budget, verify):
            _resp, exc, rotate = _call_rotate(SECRET)
        assert exc is not None and exc.status_code == 401
        verify.assert_not_called()
        rotate.assert_not_called()

    def test_store_error_fails_closed_without_leaking_secret(self):
        boom = RuntimeError("verify failed for " + SECRET)
        with (
            patch("src.api.get_db", return_value=object()),
            patch(
                "src.core.admin.auth.helpers._check_admin_password_budget",
                return_value=True,
            ),
            patch(
                "src.core.admin.auth.helpers._verify_admin_password", side_effect=boom
            ),
        ):
            _resp, exc, rotate = _call_rotate(SECRET)
        assert exc is not None and exc.status_code == 401
        assert SECRET not in str(exc.detail)
        rotate.assert_not_called()

    def test_valid_confirmation_allows_rotation(self):
        with _gate() as (_db, _budget, verify):
            response, exc, rotate = _call_rotate(SECRET)
        assert exc is None
        assert response.token == "server-generated-replacement-secret"
        verify.assert_called_once()
        assert verify.call_args.args[2] == SECRET
        rotate.assert_called_once()
        # The new secret is generated server-side, never taken from the body.
        supplied = rotate.call_args.args[2]
        assert supplied and supplied != SECRET

    def test_failure_detail_never_contains_confirmation_secret(self):
        with _gate(password_result=(False, None, "Incorrect current password")):
            _resp, exc, _rotate = _call_rotate(SECRET)
        assert exc is not None
        assert SECRET not in str(exc.detail)

    def test_successful_step_up_refunds_the_account_budget(self):
        # A correct confirmation proves possession of the credential, so the
        # slot it consumed must be refunded -- otherwise an operator doing
        # several distinct confirmations in one session gets throttled out.
        with (
            _gate() as (_db, _budget, _verify),
            patch("src.core.database.reset_rate_limit") as reset,
        ):
            _response, exc, rotate = _call_rotate(SECRET)
        assert exc is None
        rotate.assert_called_once()
        reset.assert_called_once_with(f"admin_login_account:{ADMIN_ID}")

    def test_failed_step_up_does_not_refund_the_account_budget(self):
        # Wrong guesses must stay counted: refunding them would defeat the
        # account-scoped guessing budget entirely.
        with (
            _gate(password_result=(False, None, "Incorrect current password")) as (
                _db,
                _budget,
                _verify,
            ),
            patch("src.core.database.reset_rate_limit") as reset,
        ):
            _response, exc, rotate = _call_rotate(SECRET)
        assert exc is not None and exc.status_code == 401
        rotate.assert_not_called()
        reset.assert_not_called()

    def test_budget_refund_failure_does_not_block_the_mutation(self):
        # The refund is best effort: a briefly unavailable counter store must
        # not turn a correctly confirmed rotation into a failure.
        with (
            _gate() as (_db, _budget, _verify),
            patch(
                "src.core.database.reset_rate_limit",
                side_effect=RuntimeError("counter store down"),
            ),
        ):
            _response, exc, rotate = _call_rotate(SECRET)
        assert exc is None
        rotate.assert_called_once()


class TestStepUpConfirmationShape:
    """Only a non-empty string can be a password confirmation."""

    @pytest.mark.parametrize("confirmation", ["", 0, 1, b"secret", ["secret"], {}])
    def test_non_string_or_empty_confirmation_is_refused_before_verifying(
        self, confirmation
    ):
        from src.api.routes.admin import security as security_routes

        with _gate() as (_db, budget, verify):
            with pytest.raises(HTTPException) as exc:
                security_routes._require_admin_reauth(ADMIN_ID, confirmation)
        assert exc.value.status_code == 401
        assert exc.value.detail["error"]["message"] == "Step-up authentication required"
        budget.assert_not_called()
        verify.assert_not_called()


def _build_create_request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/security/access-tokens",
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


def _call_create(confirm_password):
    """Invoke the real create route; return (response, exception, create_mock)."""
    from src.api.routes.admin import security as security_routes

    body = AccessTokenCreateRequest(
        name="t", description=None, token=None, confirm_password=confirm_password
    )
    with (
        patch.object(security_routes, "check_host_restriction"),
        patch.object(
            security_routes, "require_admin_permission", return_value=ADMIN_ID
        ),
        patch.object(security_routes, "log_admin_mutation"),
        patch(
            "src.core.auth.create_api_access_token", return_value=_fake_token()
        ) as create,
    ):
        try:
            response = asyncio.run(
                security_routes.create_access_token(_build_create_request(), body)
            )
            return response, None, create
        except HTTPException as exc:
            return None, exc, create


class TestTokenCreationStepUp:
    """Creating a token mints the same fresh bearer secret as rotating one.

    A rotate-only step-up is bypassable by creating a replacement token
    instead, so the same gate must cover creation. These tests drive the real
    create route with only the low-level primitives stubbed.
    """

    def test_missing_confirmation_refuses_without_creating(self):
        with _gate() as (_db, budget, verify):
            _resp, exc, create = _call_create(None)
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_not_called()
        budget.assert_not_called()
        create.assert_not_called()

    def test_wrong_confirmation_refuses_without_creating(self):
        with _gate(password_result=(False, None, "Incorrect current password")) as (
            _db,
            _budget,
            verify,
        ):
            _resp, exc, create = _call_create(SECRET)
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        verify.assert_called_once()
        assert verify.call_args.args[2] == SECRET
        create.assert_not_called()

    def test_exhausted_budget_refuses_without_creating(self):
        with _gate(budget_ok=False) as (_db, budget, verify):
            _resp, exc, create = _call_create(SECRET)
        assert exc is not None and exc.status_code == 429
        budget.assert_called_once()
        verify.assert_not_called()
        create.assert_not_called()

    def test_valid_confirmation_allows_creation(self):
        with _gate() as (_db, _budget, verify):
            response, exc, create = _call_create(SECRET)
        assert exc is None
        assert response.token == "server-generated-replacement-secret"
        verify.assert_called_once()
        create.assert_called_once()
        supplied = create.call_args.args[2]
        assert supplied and supplied != SECRET

    def test_failure_detail_never_contains_secret(self):
        with _gate(password_result=(False, None, "Incorrect current password")):
            _resp, exc, _create = _call_create(SECRET)
        assert exc is not None
        assert SECRET not in str(exc.detail)
