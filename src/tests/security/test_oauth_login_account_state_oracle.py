"""OAuth callback must not leak account state through its FAILED response.

``auth.oauth_login()`` returns fine-grained ``AuthResult.message`` values for
distinct internal states:

* ``"Age verification required"`` (age gate),
* ``"Account locked"`` and ``"Account is scheduled for deletion"`` (existing
  account whose state changed since the assertion was minted),
* ``"User creation failed"`` and the registration ``AuthError`` text (a new
  account that could not be provisioned, including "already exists"),

The callback used to echo that string verbatim AND choose the HTTP status from
its text (``400 if "Age" in message else 401``). A caller holding a provider
assertion for a victim could therefore learn whether the account exists, is
locked, or is scheduled for deletion -- the same existence oracle the password,
passkey and 2FA login routes already normalise.

Non-vacuity: each test first proves the two *different* core reasons actually
reached ``auth.oauth_login`` (stub records the call), then requires the two
client-visible responses to be byte-identical. Against the previous code these
assertions fail on both status and detail, so a pass can only come from the
boundary mapping. The detailed reason is retained in the internal log.
"""

from __future__ import annotations

import asyncio
import inspect
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.routes.auth import oauth as oauth_mod
from src.api.schemas.auth import OAuthCallbackRequest
from src.core.auth.models import AuthResult, AuthStatus

pytestmark = [pytest.mark.security, pytest.mark.unit]


# The core really distinguishes these; the client must not.
_REASONS = (
    "Account locked",
    "Account is scheduled for deletion",
    "User creation failed",
    "Age verification required",
)


def _client_context():
    token_response = MagicMock()
    token_response.raise_for_status = lambda: None
    token_response.json = lambda: {"access_token": "access-token"}

    user_response = MagicMock()
    user_response.raise_for_status = lambda: None
    user_response.json = lambda: {
        "sub": "external-victim-id",
        "email": "victim@example.com",
        "email_verified": True,
        "name": "victim",
    }

    client = MagicMock()
    client.post = AsyncMock(return_value=token_response)
    client.get = AsyncMock(return_value=user_response)
    ctx = MagicMock()
    ctx.__aenter__ = AsyncMock(return_value=client)
    ctx.__aexit__ = AsyncMock(return_value=None)
    return ctx


def _config_get(key, default=None):
    if key == "oauth":
        return {"google": {"client_id": "client-id", "client_secret": "client-secret"}}
    return default


def _failed(reason: str):
    """Drive the real callback with a stubbed FAILED core verdict."""
    auth = MagicMock()
    auth.oauth_login.return_value = AuthResult(status=AuthStatus.FAILED, message=reason)
    state = SimpleNamespace(
        nonce=None,
        nonce_value=None,
        cookie_issued=False,
        pkce_challenge=None,
    )
    request = SimpleNamespace(
        cookies={}, client=("1.2.3.4", 1), headers={"User-Agent": "test-agent"}
    )
    body = OAuthCallbackRequest(code="code", state="state", redirect_uri="http://x/cb")

    with (
        patch.object(oauth_mod, "_redirect_uri_is_allowed", return_value=True),
        patch.object(oauth_mod, "verify_oauth_state", return_value=(True, state, None)),
        patch.object(oauth_mod.httpx, "AsyncClient", return_value=_client_context()),
        patch.object(oauth_mod.api, "get_auth", return_value=auth),
        patch.object(oauth_mod, "_oauth_get_client_ip", return_value="1.2.3.4"),
        patch.object(oauth_mod.config_util, "get", side_effect=_config_get),
    ):
        with pytest.raises(HTTPException) as caught:
            asyncio.run(oauth_mod.oauth_callback(request, MagicMock(), "google", body))
    return caught.value, auth


def _wire(err: HTTPException) -> tuple[int, str]:
    """The entire client-visible response, used for byte-for-byte equality."""
    return (err.status_code, str(err.detail))


def test_distinct_account_states_are_indistinguishable_on_the_wire():
    """Locked vs scheduled-for-deletion must share one status and one body."""
    locked, locked_auth = _failed("Account locked")
    deletion, deletion_auth = _failed("Account is scheduled for deletion")

    # Non-vacuous: two genuinely different internal reasons reached the core.
    assert locked_auth.oauth_login.called and deletion_auth.oauth_login.called
    assert (
        locked_auth.oauth_login.call_args.kwargs["provider"]
        == deletion_auth.oauth_login.call_args.kwargs["provider"]
        == "google"
    )
    assert _wire(locked) == _wire(deletion)


def test_age_gate_and_account_state_share_one_response():
    """Even the message-derived 400/401 split must disappear."""
    age, age_auth = _failed("Age verification required")
    locked, locked_auth = _failed("Account locked")
    assert age_auth.oauth_login.called and locked_auth.oauth_login.called
    assert _wire(age) == _wire(locked)


def test_every_failed_reason_shares_one_response():
    responses = [_wire(_failed(reason)[0]) for reason in _REASONS]
    assert len(set(responses)) == 1


def test_failed_response_never_echoes_the_core_message():
    err, auth = _failed("Account is scheduled for deletion")
    assert auth.oauth_login.called
    assert err.status_code == 401
    assert err.detail == {"error": {"code": 401, "message": "Authentication required"}}
    for marker in ("locked", "deletion", "Age", "creation", "scheduled"):
        assert marker not in str(err.detail)


def test_detailed_reason_is_logged_internally_with_masked_external_id():
    """Operators keep the reason; the provider id is masked before logging."""
    reason = "Account locked"
    state = SimpleNamespace(
        nonce=None,
        nonce_value=None,
        cookie_issued=False,
        pkce_challenge=None,
    )
    request = SimpleNamespace(
        cookies={}, client=("1.2.3.4", 1), headers={"User-Agent": "test-agent"}
    )
    body = OAuthCallbackRequest(code="code", state="state", redirect_uri="http://x/cb")
    auth = MagicMock()
    auth.oauth_login.return_value = AuthResult(status=AuthStatus.FAILED, message=reason)

    with (
        patch.object(oauth_mod, "_redirect_uri_is_allowed", return_value=True),
        patch.object(oauth_mod, "verify_oauth_state", return_value=(True, state, None)),
        patch.object(oauth_mod.httpx, "AsyncClient", return_value=_client_context()),
        patch.object(oauth_mod.api, "get_auth", return_value=auth),
        patch.object(oauth_mod, "_oauth_get_client_ip", return_value="1.2.3.4"),
        patch.object(oauth_mod.config_util, "get", side_effect=_config_get),
        patch.object(oauth_mod.logger, "warning") as log_warning,
    ):
        with pytest.raises(HTTPException):
            asyncio.run(oauth_mod.oauth_callback(request, MagicMock(), "google", body))

    logged = " ".join(
        str(part)
        for call in log_warning.call_args_list
        for part in (call.args, call.kwargs)
    )
    assert reason in logged, logged  # the internal diagnostic is retained
    assert "external-victim-id" not in logged, logged  # masked before the sink


def test_oauth_callback_source_never_derives_a_client_message_from_result_message():
    """Static pin: the FAILED branch maps, it does not forward ``result.message``."""
    source = inspect.getsource(oauth_mod.oauth_callback)
    assert '"message": result.message' not in source
    assert 'if "Age" in str(result.message)' not in source
    assert "_OAUTH_LOGIN_FAILURE_MESSAGE" in source
    assert "logger.warning" in source
