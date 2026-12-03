"""Site-wide session purge requires the same step-up as force-logout.

``POST /admin/security/logout-all`` revokes every session and drops every live
socket. A valid admin session plus ``admin.security.logout_all`` is not enough:
the sibling secret-minting and per-user force-logout routes in the same module
already require a fresh-password step-up. This test drives the real gate in
``security.py`` (only its low-level primitives are stubbed) and asserts that a
missing, wrong/stale or over-budget confirmation is denied before any global
revocation runs, while a valid one succeeds.
"""

import asyncio
from contextlib import contextmanager
from unittest.mock import patch

from fastapi import HTTPException

from src.api.schemas.admin import LogoutAllRequest

ADMIN_ID = 7331
SECRET = "correct horse battery staple"
_NO_BODY = object()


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


def _call_logout_all(confirm_password):
    """Invoke the real route; return (response, exception, revoke_mock)."""
    from src.api.routes.admin import security as routes

    body = (
        None
        if confirm_password is _NO_BODY
        else LogoutAllRequest(confirm_password=confirm_password)
    )
    with (
        patch.object(routes, "check_host_restriction"),
        patch.object(routes, "require_admin_permission", return_value=ADMIN_ID),
        patch.object(routes, "log_admin_mutation"),
        patch("src.core.auth.logout_all_users", return_value=None) as revoke,
        patch("src.utils.system_alerts.record_system_alert"),
        patch("src.api.websocket.is_setup", return_value=False),
    ):
        try:
            response = asyncio.run(routes.logout_all_users(None, body))
            return response, None, revoke
        except HTTPException as exc:
            return None, exc, revoke


def test_logout_all_requires_fresh_password_stepup():
    # Missing confirmation (older client with no body) fails closed before
    # either the budget or the KDF is touched, and before any revocation.
    for missing in (_NO_BODY, None):
        with _gate() as (budget, verify):
            response, exc, revoke = _call_logout_all(missing)
        assert response is None
        assert exc.status_code == 401
        assert exc.detail["error"]["message"] == "Step-up authentication required"
        assert budget.call_count == 0
        assert verify.call_count == 0
        assert revoke.call_count == 0

    # Wrong / stale confirmation (a password rotated since the session began)
    # is rejected with the same uniform error and never revokes anything.
    with _gate(password_result=(False, None, "Incorrect current password")) as (
        budget,
        verify,
    ):
        response, exc, revoke = _call_logout_all("rotated password")
    assert response is None
    assert exc.status_code == 401
    assert exc.detail["error"]["message"] == "Step-up authentication required"
    assert budget.call_count == 1
    assert verify.call_count == 1
    assert revoke.call_count == 0

    # An exhausted/expired account-scoped budget fails closed with 429.
    with _gate(budget_ok=False) as (budget, verify):
        response, exc, revoke = _call_logout_all(SECRET)
    assert response is None
    assert exc.status_code == 429
    assert budget.call_count == 1
    assert verify.call_count == 0
    assert revoke.call_count == 0

    # A valid fresh confirmation allows the global purge exactly once.
    with _gate() as (budget, verify):
        response, exc, revoke = _call_logout_all(SECRET)
    assert exc is None
    assert response.success is True
    assert budget.call_count == 1
    assert verify.call_count == 1
    assert verify.call_args.args[2] == SECRET
    assert revoke.call_count == 1
