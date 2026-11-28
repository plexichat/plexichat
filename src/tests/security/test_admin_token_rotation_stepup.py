"""Admin access-token rotation requires a fresh password step-up.

Rotating a token mints a new bearer secret and returns it to the caller, so a
valid admin session + scope is not sufficient: a stolen session could rotate
a token and exfiltrate the replacement. This drives the real gate in
``security.py`` (low-level admin-auth primitives are stubbed, not the gate)
and asserts fail-closed behavior for missing / wrong / throttled / errored
confirmations and success for a valid one. The submitted secret is never
echoed in an error detail.
"""

import asyncio
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import HTTPException
from starlette.requests import Request

from src.api.schemas.admin import AccessTokenRotateRequest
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
    from src.api.routes.admin import security as security_routes

    body = AccessTokenRotateRequest(token=None, confirm_password=confirm_password)
    with (
        patch.object(security_routes, "check_host_restriction"),
        patch.object(security_routes, "require_admin_permission", return_value=ADMIN_ID),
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
    """Stub only the low-level primitives; keep the route gate itself real."""
    db_value = None if db is False else (object() if db is None else db)
    with patch("src.api.get_db", return_value=db_value), patch(
        "src.core.admin.auth.helpers._check_admin_password_budget",
        return_value=budget_ok,
    ), patch(
        "src.core.admin.auth.helpers._verify_admin_password",
        return_value=password_result,
    ):
        yield


class TestTokenRotationStepUp:
    def test_missing_confirmation_refuses_without_rotating(self):
        with _gate():
            _resp, exc, rotate = _call_rotate(None)
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        rotate.assert_not_called()

    def test_wrong_confirmation_refuses_without_rotating(self):
        with _gate(password_result=(False, None, "Incorrect current password")):
            _resp, exc, rotate = _call_rotate(SECRET)
        assert exc is not None and exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        rotate.assert_not_called()

    def test_exhausted_budget_refuses_without_rotating(self):
        with _gate(budget_ok=False):
            _resp, exc, rotate = _call_rotate(SECRET)
        assert exc is not None and exc.status_code == 429
        rotate.assert_not_called()

    def test_database_unavailable_fails_closed(self):
        with _gate(db=False):
            _resp, exc, rotate = _call_rotate(SECRET)
        assert exc is not None and exc.status_code == 401
        rotate.assert_not_called()

    def test_store_error_fails_closed_without_leaking_secret(self):
        boom = RuntimeError("verify failed for " + SECRET)
        with patch("src.api.get_db", return_value=object()), patch(
            "src.core.admin.auth.helpers._check_admin_password_budget",
            return_value=True,
        ), patch(
            "src.core.admin.auth.helpers._verify_admin_password", side_effect=boom
        ):
            _resp, exc, rotate = _call_rotate(SECRET)
        assert exc is not None and exc.status_code == 401
        assert SECRET not in str(exc.detail)
        rotate.assert_not_called()

    def test_valid_confirmation_allows_rotation(self):
        with _gate():
            response, exc, rotate = _call_rotate(SECRET)
        assert exc is None
        assert response.token == "server-generated-replacement-secret"
        rotate.assert_called_once()
        supplied = rotate.call_args.args[2]
        assert supplied and supplied != SECRET

    def test_failure_detail_never_contains_confirmation_secret(self):
        with _gate(password_result=(False, None, "Incorrect current password")):
            _resp, exc, _rotate = _call_rotate(SECRET)
        assert exc is not None
        assert SECRET not in str(exc.detail)
