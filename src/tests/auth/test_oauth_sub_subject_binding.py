"""OIDC subject binding: the signed ID-token ``sub`` must match the identity
used for account linking.

The callback validates the ID token's signature/claims but previously ignored
its ``sub`` and linked the account using only the bearer-authenticated
userinfo response.  OIDC Core 1.0 section 5.3.2 requires the UserInfo ``sub``
to match the ID token ``sub``; a mismatch means the two responses do not
describe the same subject (token substitution).  These tests prove a validly
signed ID token with subject A can no longer be linked to a userinfo identity
B, while a matching subject still reaches the link boundary.
"""

import contextlib
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import jwt as _jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException

from src.api.routes.auth import oauth as oauth_mod
from src.api.routes.auth.oauth import (
    _assert_id_token_subject_binding,
    _decode_id_token,
    _validate_id_token_claims,
)

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_KID = "binding-test-key"


def _signed_id_token(sub: str, issuer: str = "https://accounts.google.com") -> str:
    now = int(time.time())
    claims = {
        "iss": issuer,
        "aud": "client-id",
        "sub": sub,
        "iat": now,
        "exp": now + 600,
    }
    return _jwt.encode(claims, _KEY, algorithm="RS256", headers={"kid": _KID})


@contextlib.contextmanager
def _pinned_jwks():
    class _SigningKey:
        def __init__(self, key):
            self.key = key.public_key()

    class _Client:
        def __init__(self, url, **kwargs):
            assert isinstance(url, str) and url.startswith("https://")

        def get_signing_key_from_jwt(self, token):
            if _jwt.get_unverified_header(token).get("kid") != _KID:
                raise _jwt.PyJWKClientError("unknown kid")
            return _SigningKey(_KEY)

    with patch.object(_jwt, "PyJWKClient", _Client):
        yield


def _json_response(payload):
    resp = MagicMock()
    resp.raise_for_status = lambda: None
    resp.status_code = 200
    resp.json = lambda: payload
    return resp


def _token_context(id_token: str, userinfo):
    token_resp = _json_response({"access_token": "tok", "id_token": id_token})
    client = MagicMock()
    client.post = AsyncMock(return_value=token_resp)
    client.get = AsyncMock(return_value=_json_response(userinfo))
    context = MagicMock()
    context.__aenter__ = AsyncMock(return_value=client)
    context.__aexit__ = AsyncMock(return_value=None)
    return context, client


def _patches(context, auth):
    state = SimpleNamespace(
        nonce=None, nonce_value=None, cookie_issued=False, pkce_challenge=None
    )
    return (
        patch.object(oauth_mod.httpx, "AsyncClient", return_value=context),
        patch.object(oauth_mod.api, "get_auth", return_value=auth),
        patch.object(oauth_mod, "_redirect_uri_is_allowed", return_value=True),
        patch.object(oauth_mod, "verify_oauth_state", return_value=(True, state, None)),
        patch.object(oauth_mod, "_oauth_get_client_ip", return_value="1.2.3.4"),
        patch.object(
            oauth_mod.config_util,
            "get",
            return_value={"google": {"client_id": "client-id", "client_secret": "s"}},
        ),
    )


@pytest.mark.auth
def test_helper_binds_subject_and_skips_plain_oauth():
    # No ID token -> nothing to bind against.
    _assert_id_token_subject_binding("anything", None)
    # Matching subject passes; mismatch fails closed.
    _assert_id_token_subject_binding("victim-sub", "victim-sub")
    with pytest.raises(HTTPException) as exc:
        _assert_id_token_subject_binding("attacker-sub", "victim-sub")
    assert exc.value.status_code == 401
    assert "subject" in str(exc.value.detail).lower()
    # Non-string / missing userinfo identity cannot bind to a real subject.
    with pytest.raises(HTTPException):
        _assert_id_token_subject_binding(None, "victim-sub")


@pytest.mark.auth
def test_valid_id_token_subject_is_checked_by_claim_gate():
    """Sanity: the harness ID token passes all claim/signature checks."""
    token = _signed_id_token("victim-sub")
    header, claims = _decode_id_token(token)
    with (
        _pinned_jwks(),
        patch.object(
            oauth_mod.config_util,
            "get",
            return_value={"google": {"client_id": "client-id"}},
        ),
    ):
        _validate_id_token_claims(header, claims, "google", "client-id", token)
    assert claims["sub"] == "victim-sub"


@pytest.mark.asyncio
@pytest.mark.auth
async def test_callback_rejects_userinfo_sub_mismatch():
    """A signed subject A with a userinfo subject B must not link."""
    from src.api.routes.auth.oauth import oauth_callback
    from src.api.schemas.auth import OAuthCallbackRequest

    context, client = _token_context(
        _signed_id_token("victim-sub"),
        {"sub": "attacker-sub", "email": "a@example.com", "email_verified": True},
    )
    auth = MagicMock()
    request = SimpleNamespace(cookies={}, headers={}, client=("1.2.3.4", 1))
    with _pinned_jwks(), contextlib.ExitStack() as stack:
        for p in _patches(context, auth):
            stack.enter_context(p)
        with pytest.raises(HTTPException) as exc:
            await oauth_callback(
                request,
                MagicMock(),
                "google",
                OAuthCallbackRequest(state="s", code="c", redirect_uri="http://x/cb"),
            )
    assert exc.value.status_code == 401
    assert "subject" in str(exc.value.detail).lower()
    auth.oauth_login.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.auth
async def test_callback_allows_matching_subject_to_reach_link_boundary():
    """A matching subject passes the gate and reaches oauth_login with it."""
    from src.api.routes.auth.oauth import oauth_callback
    from src.api.schemas.auth import OAuthCallbackRequest

    context, client = _token_context(
        _signed_id_token("victim-sub"),
        {"sub": "victim-sub", "email": "v@example.com", "email_verified": True},
    )

    class _Stop(Exception):
        pass

    auth = MagicMock()
    auth.oauth_login.side_effect = _Stop
    request = SimpleNamespace(cookies={}, headers={}, client=("1.2.3.4", 1))
    with _pinned_jwks(), contextlib.ExitStack() as stack:
        for p in _patches(context, auth):
            stack.enter_context(p)
        with pytest.raises(HTTPException) as exc:
            await oauth_callback(
                request,
                MagicMock(),
                "google",
                OAuthCallbackRequest(state="s", code="c", redirect_uri="http://x/cb"),
            )
    # _Stop is swallowed into a generic 401; reaching oauth_login is the proof
    # the subject gate allowed the matching identity through.
    assert exc.value.status_code == 401
    auth.oauth_login.assert_called_once()
    assert auth.oauth_login.call_args.kwargs["external_id"] == "victim-sub"


@pytest.mark.asyncio
@pytest.mark.auth
async def test_gitlab_oidc_userinfo_sub_mismatch_is_rejected():
    """The GitLab OIDC UserInfo subject is bound to the signed ID token too."""
    from src.api.routes.auth.oauth import oauth_callback
    from src.api.schemas.auth import OAuthCallbackRequest

    context, client = _token_context(
        _signed_id_token("victim-sub", issuer="https://gitlab.com"), {}
    )
    # First GET: GitLab REST /user; second GET: GitLab OIDC userinfo.
    client.get = AsyncMock(
        side_effect=[
            _json_response({"id": 9, "username": "attacker"}),
            _json_response(
                {
                    "sub": "attacker-sub",
                    "email": "a@example.com",
                    "email_verified": True,
                }
            ),
        ]
    )
    auth = MagicMock()
    request = SimpleNamespace(cookies={}, headers={}, client=("1.2.3.4", 1))
    patches = list(_patches(context, auth))
    patches[-1] = patch.object(
        oauth_mod.config_util,
        "get",
        return_value={"gitlab": {"client_id": "client-id", "client_secret": "s"}},
    )
    with _pinned_jwks(), contextlib.ExitStack() as stack:
        for p in patches:
            stack.enter_context(p)
        with pytest.raises(HTTPException) as exc:
            await oauth_callback(
                request,
                MagicMock(),
                "gitlab",
                OAuthCallbackRequest(state="s", code="c", redirect_uri="http://x/cb"),
            )
    assert exc.value.status_code == 401
    assert "subject" in str(exc.value.detail).lower()
    auth.oauth_login.assert_not_called()
