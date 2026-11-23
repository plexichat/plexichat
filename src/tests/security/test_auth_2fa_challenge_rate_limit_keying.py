"""The anonymous 2FA-challenge route must keep its rate-limit key on the client IP.

``POST /api/v1/auth/2fa`` completes a login challenge using only a body
``challenge_token`` + ``code``; it never reads ``request.state.user``. It carries
a strict route cap in ``DEFAULT_ROUTE_LIMITS`` (5/min, burst 2). It was missing
from ``StaticPolicy.public_endpoints``, so ``AuthenticationMiddleware`` still
resolved any bearer token / session cookie attached to the request and placed a
verified user in ``request.state``. ``get_user_info_from_request`` then keyed the
route bucket on that ``user_id`` instead of the trusted client IP.

A caller holding several throwaway / unverified accounts (each with a session
from auto-login at registration) can rotate the Authorization header across
them. Each account gets its OWN fresh bucket from one source IP, so the strict
per-IP brute-force cap never binds and TOTP / backup-code guessing is unbounded.

Non-vacuity: on the unfixed tree six alternating requests from one IP (two
accounts, three each) are all allowed and ``state.user`` is set; after the fix
the path is public, no user is resolved, all six share one IP bucket and the
cap binds. The password-reset routes (fixed separately) and login/register are
controls that already pass.

Run with::

    pytest src/tests/security/test_auth_2fa_challenge_rate_limit_keying.py -q -n 0
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.api.middleware import policy_cache
from src.core.auth.models import AccountType, TokenInfo

pytestmark = pytest.mark.security

IP = "203.0.113.9"
PATH = "/api/v1/auth/2fa"


def _token(user_id: int) -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=user_id,
        user_id=user_id,
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username=f"u{user_id}",
        account_type=AccountType.USER,
    )


def _scope(path: str, token: str) -> dict:
    return {
        "type": "http",
        "method": "POST",
        "path": path,
        "headers": [
            (b"host", b"testserver"),
            (b"authorization", f"Bearer {token}".encode()),
        ],
        "query_string": b"",
        "scheme": "http",
        "server": ("testserver", 80),
        "client": (IP, 12345),
    }


def _auth_for(tokens: dict[str, TokenInfo]):
    return SimpleNamespace(
        verify_token=lambda token, *a, **kw: tokens.get(token),
        is_api_access_token_required=lambda: False,
    )


async def _drive(path: str, token: str, tokens: dict[str, TokenInfo]):
    """Run auth -> rate-limit middleware; return (user_set, status)."""
    from src.api.middleware.authentication import AuthenticationMiddleware
    from src.api.middleware.rate_limiting import get_user_info_from_request
    from src.core.ratelimit.middleware import RateLimitMiddlewareASGI

    scope = _scope(path, token)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    statuses = []

    async def send(message):
        if message["type"] == "http.response.start":
            statuses.append(message["status"])

    async def noop_app(_scope, _receive, _send):
        await _send({"type": "http.response.start", "status": 200, "headers": []})
        await _send({"type": "http.response.body", "body": b"ok"})

    limiter = RateLimitMiddlewareASGI(
        app=noop_app,
        get_user_info=get_user_info_from_request,
        include_headers_on_success=False,
    )

    with (
        patch("src.api.is_self_test_request", return_value=False),
        patch("src.api.get_auth", return_value=_auth_for(tokens)),
        patch("src.api.get_db", return_value=None),
        patch("src.api.middleware.rate_limiting.cached_client_ip", return_value=IP),
    ):
        await AuthenticationMiddleware(limiter)(scope, receive, send)

    return scope["state"].get("user") is not None, (statuses[-1] if statuses else None)


def test_2fa_challenge_route_is_declared_public():
    """Root cause: this anonymous route must be in StaticPolicy.public_endpoints."""
    policy_cache.clear_static_policy_cache()
    policy = policy_cache.get_static_policy()
    prefix = policy.api_prefix

    # Controls: sibling anonymous auth routes are already public.
    for name in ("login", "register", "resend-verification"):
        assert f"{prefix}/auth/{name}" in policy.public_endpoints

    assert f"{prefix}/auth/2fa" in policy.public_endpoints


@pytest.mark.asyncio
async def test_bearer_token_on_2fa_challenge_does_not_resolve_a_user():
    """A valid token on this anonymous route must not set request.state.user."""
    policy_cache.clear_static_policy_cache()
    tokens = {"tok-a": _token(101)}

    user_set, status = await _drive(PATH, "tok-a", tokens)

    assert status == 200
    assert user_set is False, (
        "AuthenticationMiddleware resolved a bearer token on the anonymous "
        "2FA challenge route, so the rate limiter keys on that account instead "
        "of the client IP"
    )


@pytest.mark.asyncio
async def test_rotating_accounts_cannot_multiply_the_2fa_challenge_budget(
    setup_ratelimit,
):
    """Twelve challenges from one IP must hit one bucket, not two per-account ones.

    The route cap is 5/min with burst 2, so a single bucket holds 7 requests:
    12 requests (6 per account) all fit under two per-account buckets on the
    unfixed tree, but must exceed one shared IP bucket after the fix.
    """
    policy_cache.clear_static_policy_cache()
    tokens = {"tok-a": _token(101), "tok-b": _token(202)}

    results = []
    for i in range(12):
        token = "tok-a" if i < 6 else "tok-b"
        results.append(await _drive(PATH, token, tokens))

    statuses = [status for _user_set, status in results]
    # Unfixed: two distinct user_ids each get a fresh 7-request bucket -> all
    # twelve allowed. Fixed: one shared 7-request IP bucket -> 429 from the
    # eighth request onward.
    assert statuses[:6] == [200] * 6
    assert 429 in statuses[6:], (
        f"rotating two account tokens from one IP yielded statuses {statuses}; "
        "the strict per-IP 2FA challenge cap was bypassed"
    )
