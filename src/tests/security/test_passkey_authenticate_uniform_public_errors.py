"""FINAL complementary sweep: public passkey auth must not leak account state.

``POST /api/v1/auth/passkeys/authenticate`` is an unauthenticated login-entry
route. The core ``verify_passkey_authentication`` raises *distinct* internal
exceptions for materially different account states:

* ``InvalidCredentialsError`` -- a wrong/failed passkey assertion,
* ``AccountLockedError``      -- a locked account (and a deletion-scheduled /
  "frozen" account),
* ``UserNotFoundError``       -- a credential whose user row no longer exists,
* ``EmailNotVerifiedError``   -- a healthy credential whose email is unverified.

Before the fix the route mapped only ``InvalidCredentialsError``/``ValueError``
to 401 ``"Authentication required"`` while ``AccountLockedError`` got a distinct
403 ``"Access denied"`` body, and ``UserNotFoundError`` /
``EmailNotVerifiedError`` fell through to a 500. An unauthenticated caller who
possesses a valid assertion could therefore enumerate account state from the
status code and message text -- the exact existence oracle the other public
auth routes (login, admin login, 2FA, OAuth, reset) already normalise.

This module is deliberately non-vacuous: each test feeds two or more *different*
core exception instances into the real route, asserts the core was actually
reached (distinct reason strings reach the auth stub), and requires the HTTP
responses to be byte-identical. On the unfixed tree the assertions fail because
403/500 bodies differ from the 401 body.

Run with::

    pytest src/tests/security/test_passkey_authenticate_uniform_public_errors.py -q -n 0
"""

from __future__ import annotations

import asyncio
import inspect
import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request

import src.api as api
from src.api.routes.auth import passkeys as passkeys_mod
from src.api.schemas.auth import PasskeyAuthenticateRequest
from src.core.auth.exceptions import (
    AccountLockedError,
    EmailNotVerifiedError,
    InvalidCredentialsError,
    UserNotFoundError,
)
from src.core.auth.models import AuthStatus

pytestmark = [pytest.mark.security, pytest.mark.unit]

# Unwrap the decorator rate limiter so these tests drive the actual route body,
# not its limiter wrapper (rate limiting is covered by its own dedicated test).
_ROUTE = inspect.unwrap(passkeys_mod.passkey_authenticate)

_BODY = PasskeyAuthenticateRequest(challenge_id="c" * 32, credential={"id": "abc"})
_UNIFORM = {"error": {"code": 401, "message": "Authentication required"}}
_UNIFORM_WIRE = (401, json.dumps(_UNIFORM, sort_keys=True))


def _request() -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/auth/passkeys/authenticate",
            "headers": [(b"user-agent", b"probe")],
            "client": ("203.0.113.9", 12345),
            "query_string": b"",
        }
    )


class _Auth:
    """Auth core double that raises a distinct internal reason per state."""

    def __init__(self, exc: Exception):
        self.exc = exc
        self.calls: list[dict] = []

    def verify_passkey_authentication(self, **kwargs):
        self.calls.append(kwargs)
        raise self.exc


def _refusal(exc: Exception) -> tuple[HTTPException, _Auth]:
    auth = _Auth(exc)
    with patch.object(api, "get_auth", return_value=auth):
        with pytest.raises(HTTPException) as caught:
            asyncio.run(_ROUTE(_BODY, _request(), SimpleNamespace()))
    return caught.value, auth


def _wire(err: HTTPException) -> tuple[int, str]:
    """Canonical, hashable wire body: status + byte-stable serialized detail."""
    return (err.status_code, json.dumps(err.detail, sort_keys=True))


# Two genuinely distinct core failures: a wrong credential and a locked account.
_DISTINCT_FAILURES = (
    InvalidCredentialsError("Passkey authentication failed"),
    AccountLockedError("Account locked"),
)


def test_wrong_passkey_and_locked_account_are_byte_identical():
    """The 403 'Access denied' lockout body must not exist on this route."""
    responses = []
    for exc in _DISTINCT_FAILURES:
        err, auth = _refusal(exc)
        # Non-vacuous: the distinct core reason really reached the stub.
        assert auth.calls and auth.calls[0]["challenge_id"] == "c" * 32
        # The internal state reason must never reach the caller.
        assert str(exc) not in str(err.detail)
        responses.append(_wire(err))

    assert len(set(responses)) == 1, responses
    assert responses[0] == _UNIFORM_WIRE


def test_deletion_scheduled_locked_and_wrong_credential_are_byte_identical():
    """Frozen (deletion-scheduled) and locked states add no distinct body."""
    failures = (
        InvalidCredentialsError("Passkey authentication failed"),
        AccountLockedError(
            "Account is scheduled for deletion. Contact an administrator to cancel."
        ),
        AccountLockedError("Account locked"),
    )
    responses = []
    for exc in failures:
        err, auth = _refusal(exc)
        assert auth.calls
        assert str(exc) not in str(err.detail)
        responses.append(_wire(err))
    assert len(set(responses)) == 1, responses
    assert responses[0] == _UNIFORM_WIRE


def test_missing_user_and_unverified_email_are_byte_identical_to_wrong_credential():
    """No account-state exception may escape as a distinct 500/403 body."""
    failures = (
        InvalidCredentialsError("Passkey authentication failed"),
        UserNotFoundError("User not found"),
        EmailNotVerifiedError("Email not verified"),
    )
    responses = []
    for exc in failures:
        err, auth = _refusal(exc)
        assert auth.calls
        assert str(exc) not in str(err.detail)
        responses.append(_wire(err))
    assert len(set(responses)) == 1, responses
    assert responses[0] == _UNIFORM_WIRE


def test_a_valid_passkey_challenge_still_returns_a_2fa_challenge():
    """The uniform refusal must not disable the real authentication path."""
    result = SimpleNamespace(
        status=AuthStatus.TWO_FACTOR_REQUIRED,
        challenge_token="live-challenge",
        methods=["totp", "backup_code"],
        expires_in=300,
    )

    class _Working:
        def verify_passkey_authentication(self, **kwargs):
            return result

    with patch.object(api, "get_auth", return_value=_Working()):
        response = asyncio.run(_ROUTE(_BODY, _request(), SimpleNamespace()))
    assert response.status == AuthStatus.TWO_FACTOR_REQUIRED.value
    assert response.challenge_token == "live-challenge"


# --- static pins ------------------------------------------------------------


def test_uniform_public_body_is_the_canonical_refusal():
    assert passkeys_mod._PASSKEY_AUTH_FAILURE_BODY == _UNIFORM


def test_route_source_has_no_account_state_specific_refusal():
    source = inspect.getsource(passkeys_mod.passkey_authenticate)
    # No distinct 403 "Access denied" lockout branch may reappear.
    assert "Access denied" not in source
    # Every account-state failure funnels through the single uniform helper.
    assert "_passkey_auth_refusal" in source
    for name in (
        "InvalidCredentialsError",
        "AccountLockedError",
        "UserNotFoundError",
        "EmailNotVerifiedError",
    ):
        assert name in source, f"{name} no longer maps through the uniform refusal"


def test_refusal_helper_logs_the_reason_but_masks_the_challenge():
    source = inspect.getsource(passkeys_mod._passkey_auth_refusal)
    assert "logger.warning" in source
    assert "mask_string" in source
