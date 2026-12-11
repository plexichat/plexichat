"""GitHub callback must fail closed when userinfo carries no valid id.

The GitHub branch used ``str(user_info.get("id"))`` unguarded: a response
without an ``id`` yielded the literal string ``"None"`` as the external
identity. That string is truthy, so it passed the ``if not external_id``
gate and reached ``oauth_login``, whose ``(provider, external_id)`` lookup
would link every such distinct GitHub account to whichever local account
was first created under the shared ``"None"`` identity.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.routes.auth import oauth as oauth_mod
from src.api.schemas.auth import OAuthCallbackRequest
from src.core.auth.models import AuthStatus

REDIRECT = "https://app.example.com/oauth/callback"


def _json_response(payload):
    resp = MagicMock()
    resp.status_code = 200
    resp.raise_for_status = lambda: None
    resp.json = lambda: payload
    return resp


def _token_context(user_info):
    token_response = _json_response({"access_token": "tok"})
    client = MagicMock()
    client.post = AsyncMock(return_value=token_response)
    client.get = AsyncMock(return_value=_json_response(user_info))
    ctx = MagicMock()
    ctx.__aenter__ = AsyncMock(return_value=client)
    ctx.__aexit__ = AsyncMock(return_value=None)
    return ctx


def _config_patch():
    def get(key, default=None):
        if key == "oauth":
            return {
                "github": {
                    "client_id": "cid",
                    "client_secret": "secret",
                    "allowed_redirect_uris": [REDIRECT],
                }
            }
        return default

    return patch.object(oauth_mod.config_util, "get", side_effect=get)


def _state_record():
    return SimpleNamespace(
        nonce=None, nonce_value=None, cookie_issued=False, pkce_challenge=None
    )


async def _run_callback(user_info, auth):
    ctx = _token_context(user_info)
    request = SimpleNamespace(cookies={}, headers={}, client=("1.2.3.4", 1))
    body = OAuthCallbackRequest(code="c", state="s", redirect_uri=REDIRECT)
    with (
        _config_patch(),
        patch.object(oauth_mod.httpx, "AsyncClient", return_value=ctx),
        patch.object(oauth_mod.api, "get_auth", return_value=auth),
        patch.object(
            oauth_mod, "verify_oauth_state", return_value=(True, _state_record(), None)
        ),
        patch.object(oauth_mod, "_oauth_get_client_ip", return_value="1.2.3.4"),
    ):
        await oauth_mod.oauth_callback(request, MagicMock(), "github", body)


@pytest.mark.auth
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "user_info",
    [
        # Missing id entirely.
        {"login": "octo", "email": "octo@example.com", "verified": True},
        {"id": None, "login": "octo", "email": "octo@example.com", "verified": True},
        {"id": 0, "login": "octo", "email": "octo@example.com", "verified": True},
        {"id": -7, "login": "octo", "email": "octo@example.com", "verified": True},
        {"id": True, "login": "octo", "email": "octo@example.com", "verified": True},
        {"id": 1.5, "login": "octo", "email": "octo@example.com", "verified": True},
        {
            "id": "None",
            "login": "octo",
            "email": "octo@example.com",
            "verified": True,
        },
        {"id": "", "login": "octo", "email": "octo@example.com", "verified": True},
    ],
)
async def test_github_without_valid_id_never_reaches_oauth_login(user_info):
    auth = MagicMock()
    with pytest.raises(HTTPException) as exc:
        await _run_callback(user_info, auth)
    assert exc.value.status_code == 401
    assert "Could not identify user" in str(exc.value.detail)
    assert auth.oauth_login.call_count == 0


@pytest.mark.auth
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "raw_id,expected",
    [(424242, "424242"), ("424242", "424242"), ("00424242", "424242")],
)
async def test_github_with_valid_id_reaches_oauth_login(raw_id, expected):
    auth = MagicMock()
    auth.oauth_login.return_value = SimpleNamespace(
        status=AuthStatus.FAILED, message="refused", token=None, user=None
    )
    with pytest.raises(HTTPException) as exc:
        await _run_callback(
            {
                "id": raw_id,
                "login": "octo",
                "email": "octo@example.com",
                "verified": True,
            },
            auth,
        )
    # oauth_login's FAILED verdict collapses to the uniform 401, proving the
    # callback got past identity extraction and handed over the GitHub id.
    assert exc.value.status_code == 401
    assert auth.oauth_login.call_count == 1
    assert auth.oauth_login.call_args.kwargs["external_id"] == expected
    assert auth.oauth_login.call_args.kwargs["provider"] == "github"
