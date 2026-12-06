"""OAuth callback derives the request-invariant config snapshot once.

``oauth_callback`` used to re-read ``config_util.get("oauth")`` in the
redirect allow-list check, the PKCE config, the client-credential lookup and
ID-token claim validation. All of those reads return the same cached,
request-invariant snapshot; the callback now reads it once and threads the
snapshot through every gate. Every security decision consumes identical values.
"""

import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.routes.auth import oauth as oauth_mod
from src.api.routes.auth.oauth import oauth_callback
from src.api.schemas.auth import OAuthCallbackRequest

pytestmark = [pytest.mark.auth, pytest.mark.unit]

REDIRECT_URI = "http://x/cb"
OAUTH_CONFIG = {
    "google": {
        "client_id": "id",
        "client_secret": "secret",
        "allowed_redirect_uris": [REDIRECT_URI],
    }
}


def _state_record():
    return SimpleNamespace(
        nonce=None, nonce_value=None, cookie_issued=False, pkce_challenge=None
    )


def _token_context():
    token_response = MagicMock()
    token_response.raise_for_status = lambda: None
    token_response.json = lambda: {"access_token": "tok"}
    client = MagicMock()
    client.post = AsyncMock(return_value=token_response)
    userinfo = MagicMock()
    userinfo.raise_for_status = lambda: None
    userinfo.json = lambda: {"sub": "123", "email": "x@example.com"}
    client.get = AsyncMock(return_value=userinfo)
    ctx = MagicMock()
    ctx.__aenter__ = AsyncMock(return_value=client)
    ctx.__aexit__ = AsyncMock(return_value=None)
    return ctx


@pytest.mark.asyncio
async def test_callback_reads_oauth_config_once_per_request():
    """Scalar counter: one callback performs exactly one 'oauth' config read."""
    reads = []

    def counting_get(key, default=None):
        reads.append(key)
        if key == "oauth":
            return OAUTH_CONFIG
        return default

    request = SimpleNamespace(cookies={}, headers={}, client=("1.2.3.4", 1))
    with (
        patch.object(oauth_mod.config_util, "get", side_effect=counting_get),
        patch.object(oauth_mod.httpx, "AsyncClient", return_value=_token_context()),
        patch.object(oauth_mod.api, "get_auth", return_value=MagicMock()),
        patch.object(
            oauth_mod,
            "verify_oauth_state",
            return_value=(True, _state_record(), None),
        ),
        patch.object(oauth_mod, "_oauth_get_client_ip", return_value="1.2.3.4"),
    ):
        try:
            await oauth_callback(
                request,
                MagicMock(),
                "google",
                OAuthCallbackRequest(code="c", state="s", redirect_uri=REDIRECT_URI),
            )
        except HTTPException:
            # The auth stub's status is a MagicMock, so the route tail rejects
            # with 500; every config read happens before that point.
            pass

    assert reads.count("oauth") == 1, reads


@pytest.mark.unit
def test_claim_gate_uses_passed_snapshot_without_rereading_config(monkeypatch):
    """Direct callers keep the fallback; a threaded snapshot is not re-read."""
    from src.api.routes.auth.oauth import _validate_id_token_claims

    def forbidden_get(key, default=None):
        raise AssertionError(
            "oauth config must not be re-read when a snapshot is passed"
        )

    monkeypatch.setattr(oauth_mod.config_util, "get", forbidden_get)
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    claims = {
        "iss": "https://accounts.google.com",
        "aud": "client-id",
        "exp": now + 600,
        "iat": now - 10,
        "sub": "123",
    }
    snapshot = {
        "google": {
            "audience": "client-id",
            "issuers": ["https://accounts.google.com"],
        }
    }
    # The signature gate is exercised by its own regressions and would read the
    # pinned JWKS config; patch it out so this asserts only that a threaded
    # snapshot is consumed instead of re-reading the ``oauth`` config. Pass the
    # token string positionally and the snapshot as ``oauth_config``.
    with patch.object(oauth_mod, "_verify_id_token_signature", lambda *a, **k: None):
        _validate_id_token_claims(
            header, claims, "google", "client-id", "a.b.c", snapshot
        )
