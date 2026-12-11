"""GitLab callback must fail closed when neither identity source is a
valid positive-integer user id.

The GitLab branch stringified both identity sources unguarded:
``str(oidc_info["sub"])`` from the OIDC userinfo endpoint and
``str(user_info["id"])`` from REST ``/user``. A malformed value therefore
manufactured a shared literal identity -- ``"True"`` for boolean ``True``,
``"None"`` for the string ``"None"``, ``"-7"``/``"1.5"`` for negative or
float ids -- which is truthy, passes the missing-identity gate, and reaches
``oauth_login``, whose ``(provider, external_id)`` lookup would link every
such distinct GitLab account to the first local account created under that
shared id. This mirrors the GitHub ``str(user_info.get("id"))`` bug fixed in
``test_oauth_github_missing_id_fail_closed.py``; GitLab user ids (and the
OIDC ``sub``, which is its string form) are positive integers, so only that
shape is accepted and anything else leaves ``external_id`` as ``None``.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.routes.auth import oauth as oauth_mod
from src.api.schemas.auth import OAuthCallbackRequest
from src.core.auth.models import AuthStatus

REDIRECT = "https://app.example.com/oauth/callback"
EMAIL = "octo@example.com"
CONFIRMED_AT = "2024-01-01T00:00:00Z"


def _json_response(payload):
    resp = MagicMock()
    resp.status_code = 200
    resp.raise_for_status = lambda: None
    resp.json = lambda: payload
    return resp


def _token_context(rest_user_info, oidc_info):
    # Callback GET order: primary user_info fetch (REST /user payload via
    # provider_info), then the GitLab branch's OIDC userinfo fetch.
    token_response = _json_response({"access_token": "tok"})
    client = MagicMock()
    client.post = AsyncMock(return_value=token_response)
    client.get = AsyncMock(
        side_effect=[_json_response(rest_user_info), _json_response(oidc_info)]
    )
    ctx = MagicMock()
    ctx.__aenter__ = AsyncMock(return_value=client)
    ctx.__aexit__ = AsyncMock(return_value=None)
    return ctx


def _config_patch():
    def get(key, default=None):
        if key == "oauth":
            return {
                "gitlab": {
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


async def _run_callback(rest_user_info, oidc_info, auth):
    ctx = _token_context(rest_user_info, oidc_info)
    request = SimpleNamespace(cookies={}, headers={}, client=("1.2.3.4", 1))
    body = OAuthCallbackRequest(code="c", state="s", redirect_uri=REDIRECT)
    with (
        _config_patch(),
        patch.object(oauth_mod.httpx, "AsyncClient", return_value=ctx),
        patch.object(oauth_mod.api, "get_auth", return_value=auth),
        patch.object(oauth_mod, "_redirect_uri_is_allowed", return_value=True),
        patch.object(
            oauth_mod, "verify_oauth_state", return_value=(True, _state_record(), None)
        ),
        patch.object(oauth_mod, "_oauth_get_client_ip", return_value="1.2.3.4"),
    ):
        await oauth_mod.oauth_callback(request, MagicMock(), "gitlab", body)


def _oidc_verified(sub):
    return {
        "sub": sub,
        "nickname": "octo",
        "email": EMAIL,
        "email_verified": True,
    }


def _rest(user_id_value, include_id=True):
    payload = {
        "username": "octo",
        "email": EMAIL,
        "confirmed_at": CONFIRMED_AT,
    }
    if include_id:
        payload["id"] = user_id_value
    return payload


@pytest.mark.auth
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "rest_user_info,oidc_info",
    [
        # Boolean True on both sources: str(True) == "True" was a shared id.
        (_rest(True), _oidc_verified(True)),
        # Literal "None" ids: str("None") == "None" was a shared id.
        (_rest("None"), _oidc_verified(None)),
        (_rest(None, include_id=False), _oidc_verified("None")),
        # Zero / negative / float ids are not positive-integer user ids.
        (_rest(-7), _oidc_verified(0)),
        (_rest(1.5), _oidc_verified(1.5)),
        # Missing id entirely on both sources.
        (_rest(None, include_id=False), _oidc_verified(None)),
    ],
)
async def test_gitlab_without_valid_id_never_reaches_oauth_login(
    rest_user_info, oidc_info
):
    auth = MagicMock()
    with pytest.raises(HTTPException) as exc:
        await _run_callback(rest_user_info, oidc_info, auth)
    assert exc.value.status_code == 401
    assert "Could not identify user" in str(exc.value.detail)
    assert auth.oauth_login.call_count == 0


@pytest.mark.auth
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "rest_user_info,oidc_info,expected",
    [
        # OIDC sub (string form of the GitLab user id) wins over REST id.
        (_rest(999), _oidc_verified("424242"), "424242"),
        # Integer OIDC sub is normalized to its decimal string.
        (_rest(999), _oidc_verified(424242), "424242"),
        # Leading zeros are normalized away.
        (_rest(999), _oidc_verified("00424242"), "424242"),
        # No usable OIDC identity: REST /user id + confirmed email supply both.
        (_rest(6789), {"nickname": "octo"}, "6789"),
        (_rest("6789"), _oidc_verified(None), "6789"),
    ],
)
async def test_gitlab_with_valid_id_reaches_oauth_login(
    rest_user_info, oidc_info, expected
):
    auth = MagicMock()
    auth.oauth_login.return_value = SimpleNamespace(
        status=AuthStatus.FAILED, message="refused", token=None, user=None
    )
    with pytest.raises(HTTPException) as exc:
        await _run_callback(rest_user_info, oidc_info, auth)
    # oauth_login's FAILED verdict collapses to the uniform 401, proving the
    # callback got past identity extraction and handed over the GitLab id.
    assert exc.value.status_code == 401
    assert auth.oauth_login.call_count == 1
    assert auth.oauth_login.call_args.kwargs["external_id"] == expected
    assert auth.oauth_login.call_args.kwargs["provider"] == "gitlab"
