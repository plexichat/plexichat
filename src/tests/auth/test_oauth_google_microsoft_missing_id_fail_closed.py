"""Google/Microsoft callbacks must fail closed on malformed external ids.

The GitHub and GitLab branches stringified their (positive-integer) ids
unguarded, manufacturing shared literal identities ("None", "True", ...)
from malformed values. Google and Microsoft take the other shape --
opaque strings (Google OIDC ``sub``, Microsoft Graph ``id``) -- and
assigned them unchecked: ``external_id = user_info.get("sub")`` /
``user_info.get("id")``. A malformed non-string value (boolean ``True``,
integer ``123``, float, list/dict) is truthy, so it passes the
``if not external_id`` gate and reaches ``oauth_login``, whose TEXT
``(provider, external_id)`` lookup collapses distinct malformed
responses onto one shared stored identity (``True`` and ``1`` alike).
The signed-ID-token subject binding only catches this when an ID token
is present -- Google plain-OAuth flows carry none, and the Microsoft
branch is never bound -- so both branches now accept only a bounded
opaque string and leave ``external_id`` as ``None`` otherwise.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.routes.auth import oauth as oauth_mod
from src.api.schemas.auth import OAuthCallbackRequest
from src.core.auth.models import AuthStatus

REDIRECT = "https://app.example.com/oauth/callback"
EMAIL = "user@example.com"


def _json_response(payload):
    resp = MagicMock()
    resp.status_code = 200
    resp.raise_for_status = lambda: None
    resp.json = lambda: payload
    return resp


def _token_context(userinfo_responses):
    token_response = _json_response({"access_token": "tok"})
    client = MagicMock()
    client.post = AsyncMock(return_value=token_response)
    if isinstance(userinfo_responses, list):
        client.get = AsyncMock(
            side_effect=[_json_response(p) for p in userinfo_responses]
        )
    else:
        client.get = AsyncMock(return_value=_json_response(userinfo_responses))
    ctx = MagicMock()
    ctx.__aenter__ = AsyncMock(return_value=client)
    ctx.__aexit__ = AsyncMock(return_value=None)
    return ctx


def _config_patch(provider):
    def get(key, default=None):
        if key == "oauth":
            return {
                provider: {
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


async def _run_callback(provider, userinfo, auth, extra_responses=None):
    responses = (
        [userinfo, *extra_responses] if extra_responses is not None else userinfo
    )
    ctx = _token_context(responses)
    request = SimpleNamespace(cookies={}, headers={}, client=("1.2.3.4", 1))
    body = OAuthCallbackRequest(code="c", state="s", redirect_uri=REDIRECT)
    with (
        _config_patch(provider),
        patch.object(oauth_mod.httpx, "AsyncClient", return_value=ctx),
        patch.object(oauth_mod.api, "get_auth", return_value=auth),
        patch.object(oauth_mod, "_redirect_uri_is_allowed", return_value=True),
        patch.object(
            oauth_mod, "verify_oauth_state", return_value=(True, _state_record(), None)
        ),
        patch.object(oauth_mod, "_oauth_get_client_ip", return_value="1.2.3.4"),
    ):
        await oauth_mod.oauth_callback(request, MagicMock(), provider, body)


def _google_userinfo(sub_value, include_sub=True):
    payload = {"email": EMAIL, "email_verified": True, "name": "User"}
    if include_sub:
        payload["sub"] = sub_value
    return payload


def _microsoft_userinfo(id_value, include_id=True):
    payload = {"displayName": "User", "mail": EMAIL}
    if include_id:
        payload["id"] = id_value
    return payload


_MALFORMED_IDS = [
    True,
    12345,
    1.5,
    -7,
    ["shared-id"],
    {"id": "shared-id"},
    None,
    "",
    "   ",
    " leading-space",
    "inner space",
    "None",
    "True",
    "x" * 513,
]


@pytest.mark.auth
@pytest.mark.asyncio
@pytest.mark.parametrize("sub_value", _MALFORMED_IDS)
async def test_google_without_valid_sub_never_reaches_oauth_login(sub_value):
    auth = MagicMock()
    with pytest.raises(HTTPException) as exc:
        await _run_callback("google", _google_userinfo(sub_value), auth)
    assert exc.value.status_code == 401
    assert "Could not identify user" in str(exc.value.detail)
    assert auth.oauth_login.call_count == 0


@pytest.mark.auth
@pytest.mark.asyncio
async def test_google_without_sub_never_reaches_oauth_login():
    auth = MagicMock()
    with pytest.raises(HTTPException) as exc:
        await _run_callback("google", _google_userinfo(None, include_sub=False), auth)
    assert exc.value.status_code == 401
    assert "Could not identify user" in str(exc.value.detail)
    assert auth.oauth_login.call_count == 0


@pytest.mark.auth
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "id_value",
    _MALFORMED_IDS,
)
async def test_microsoft_without_valid_id_never_reaches_oauth_login(id_value):
    auth = MagicMock()
    oidc_info = {"email": EMAIL, "email_verified": True}
    with pytest.raises(HTTPException) as exc:
        await _run_callback(
            "microsoft",
            _microsoft_userinfo(id_value),
            auth,
            extra_responses=[oidc_info],
        )
    assert exc.value.status_code == 401
    assert "Could not identify user" in str(exc.value.detail)
    assert auth.oauth_login.call_count == 0


@pytest.mark.auth
@pytest.mark.asyncio
async def test_microsoft_without_id_never_reaches_oauth_login():
    auth = MagicMock()
    oidc_info = {"email": EMAIL, "email_verified": True}
    with pytest.raises(HTTPException) as exc:
        await _run_callback(
            "microsoft",
            _microsoft_userinfo(None, include_id=False),
            auth,
            extra_responses=[oidc_info],
        )
    assert exc.value.status_code == 401
    assert "Could not identify user" in str(exc.value.detail)
    assert auth.oauth_login.call_count == 0


@pytest.mark.auth
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "sub_value",
    ["112233445566778899001", "victim-sub", "123"],
)
async def test_google_with_valid_sub_reaches_oauth_login(sub_value):
    auth = MagicMock()
    auth.oauth_login.return_value = SimpleNamespace(
        status=AuthStatus.FAILED, message="refused", token=None, user=None
    )
    with pytest.raises(HTTPException) as exc:
        await _run_callback("google", _google_userinfo(sub_value), auth)
    # oauth_login's FAILED verdict collapses to the uniform 401, proving the
    # callback got past identity extraction and handed over the Google sub.
    assert exc.value.status_code == 401
    assert auth.oauth_login.call_count == 1
    assert auth.oauth_login.call_args.kwargs["external_id"] == sub_value
    assert auth.oauth_login.call_args.kwargs["provider"] == "google"


@pytest.mark.auth
@pytest.mark.asyncio
@pytest.mark.parametrize(
    "id_value",
    ["a1b2c3d4-1234-5678-9abc-def012345678", "12345"],
)
async def test_microsoft_with_valid_id_reaches_oauth_login(id_value):
    auth = MagicMock()
    auth.oauth_login.return_value = SimpleNamespace(
        status=AuthStatus.FAILED, message="refused", token=None, user=None
    )
    oidc_info = {"email": EMAIL, "email_verified": True}
    with pytest.raises(HTTPException) as exc:
        await _run_callback(
            "microsoft",
            _microsoft_userinfo(id_value),
            auth,
            extra_responses=[oidc_info],
        )
    assert exc.value.status_code == 401
    assert auth.oauth_login.call_count == 1
    assert auth.oauth_login.call_args.kwargs["external_id"] == id_value
    assert auth.oauth_login.call_args.kwargs["provider"] == "microsoft"
