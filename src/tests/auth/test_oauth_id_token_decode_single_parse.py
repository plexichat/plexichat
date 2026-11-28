"""OAuth callback derives the ID token once per request.

``oauth_callback`` decoded the token's base64url JSON segments twice in a
nonce-bound flow: once in the live nonce gate and again for claim validation
and the trusted ``sub`` projection. Both need the identical ``(header,
claims)``. The decode is now memoized in the per-request cache, so one
callback pays a single derivation; the nonce, signature and claim gates all
still run on every request.
"""

from __future__ import annotations

import base64
import hashlib
import json as _json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.routes.auth import oauth as oauth_mod
from src.api.routes.auth.oauth import oauth_callback
from src.api.schemas.auth import OAuthCallbackRequest
from src.core.database.cache.request_local import request_cache_scope

pytestmark = [pytest.mark.auth, pytest.mark.unit]


def _make_id_token(claims):
    header = base64.urlsafe_b64encode(
        _json.dumps({"alg": "none", "typ": "JWT"}).encode()
    ).rstrip(b"=")
    payload = base64.urlsafe_b64encode(_json.dumps(claims).encode()).rstrip(b"=")
    return f"{header.decode()}.{payload.decode()}.sig"


def _bound_state(nonce_raw: str) -> SimpleNamespace:
    return SimpleNamespace(
        nonce=hashlib.sha256(nonce_raw.encode("utf-8")).hexdigest(),
        nonce_value=None,
        cookie_issued=False,
        pkce_challenge=None,
    )


def _context(id_token):
    token_response = MagicMock()
    token_response.raise_for_status = lambda: None
    token_response.json = lambda: {"access_token": "tok", "id_token": id_token}
    client = MagicMock()
    client.post = AsyncMock(return_value=token_response)
    userinfo = MagicMock()
    userinfo.raise_for_status = lambda: None
    userinfo.json = lambda: {"email": "x@example.com"}
    client.get = AsyncMock(return_value=userinfo)
    ctx = MagicMock()
    ctx.__aenter__ = AsyncMock(return_value=client)
    ctx.__aexit__ = AsyncMock(return_value=None)
    return ctx


async def _run_callback(id_token, state):
    """Run the live nonce gate + claim/subject projection; return decodes."""
    calls = []
    real = oauth_mod._decode_id_token

    def counting(token, *a, **k):
        if token == id_token:
            calls.append(token)
        return real(token, *a, **k)

    request = SimpleNamespace(cookies={}, headers={}, client=("1.2.3.4", 1))
    with (
        patch.object(oauth_mod, "_decode_id_token", counting),
        patch.object(oauth_mod.httpx, "AsyncClient", return_value=_context(id_token)),
        patch.object(oauth_mod.api, "get_auth", return_value=MagicMock()),
        patch.object(oauth_mod, "_redirect_uri_is_allowed", return_value=True),
        patch.object(oauth_mod, "verify_oauth_state", return_value=(True, state, None)),
        patch.object(oauth_mod, "_oauth_get_client_ip", return_value="1.2.3.4"),
        patch.object(
            oauth_mod.config_util,
            "get",
            return_value={"google": {"client_id": "id", "client_secret": "s"}},
        ),
    ):
        with request_cache_scope():
            try:
                await oauth_callback(
                    request,
                    MagicMock(),
                    "google",
                    OAuthCallbackRequest(
                        state="s", code="c", redirect_uri="http://x/cb"
                    ),
                )
            except HTTPException:
                # alg=none is rejected by the claim gate AFTER both decodes;
                # a nonce failure would be a different defect.
                pass
    return calls


@pytest.mark.asyncio
async def test_nonce_gate_and_projection_share_one_id_token_decode():
    """One nonce-bound callback derives the stored token exactly once."""
    token = _make_id_token({"nonce": "expected-nonce", "sub": "123"})
    calls = await _run_callback(token, _bound_state("expected-nonce"))
    # Pre-fix this was 2: nonce-gate decode + claim/subject decode.
    assert len(calls) == 1


@pytest.mark.asyncio
async def test_fresh_requests_pay_one_decode_each():
    """Nothing leaks across requests: two callbacks pay two derivations."""
    token = _make_id_token({"nonce": "expected-nonce", "sub": "123"})
    state = _bound_state("expected-nonce")
    first = await _run_callback(token, state)
    second = await _run_callback(token, state)
    assert len(first) == 1
    assert len(second) == 1
