"""Anonymous auth routes must not change their rate-limit principal via a token.

``POST /auth/password-reset/request`` and ``POST /auth/password-reset/confirm``
are anonymous endpoints with strict per-IP caps in ``DEFAULT_ROUTE_LIMITS``
(3/hour and 5/min). They were missing from ``StaticPolicy.public_endpoints``,
so ``AuthenticationMiddleware`` still resolved a bearer token / session cookie
on them and put a verified user in ``request.state``. The rate limiter then
keyed the route bucket on that ``user_id`` instead of the trusted client IP.

An attacker who controls several throwaway / unverified accounts (each with a
session from its auto-login at registration) can rotate the authorization
header across them: every account gets its OWN fresh 3/hour bucket, so the
per-IP cap never binds and reset emails / blind-index lookups are unbounded.

Non-vacuity: on the unfixed tree the password-reset path is treated as private
(the middleware sets ``state.user``), and six requests from one IP alternating
between two accounts are all allowed (two 3-request buckets). After the fix the
path is public, no user is resolved, all six share one IP bucket, and the fourth
request is a 429. The login/register/resend cases are controls that already pass.

Run with::

    pytest src/tests/security/test_auth_public_endpoint_rate_limit_keying.py -q -n 0
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from starlette.requests import Request

from src.api.middleware import policy_cache
from src.core.auth.models import AccountType, TokenInfo

pytestmark = pytest.mark.security

IP = "203.0.113.9"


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
    """Run auth -> rate-limit middleware for one request; return (user_set, allowed)."""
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


def test_password_reset_routes_are_declared_public():
    """Root cause: these anonymous routes must be in StaticPolicy.public_endpoints."""
    policy_cache.clear_static_policy_cache()
    policy = policy_cache.get_static_policy()
    prefix = policy.api_prefix

    # Controls: the sibling anonymous auth routes are already public.
    for name in ("login", "register", "resend-verification"):
        assert f"{prefix}/auth/{name}" in policy.public_endpoints

    assert f"{prefix}/auth/password-reset/request" in policy.public_endpoints
    assert f"{prefix}/auth/password-reset/confirm" in policy.public_endpoints


@pytest.mark.asyncio
async def test_bearer_token_on_password_reset_path_does_not_resolve_a_user():
    """A valid token on an anonymous auth route must not set request.state.user."""
    policy_cache.clear_static_policy_cache()
    tokens = {"tok-a": _token(101)}

    user_set, status = await _drive(
        "/api/v1/auth/password-reset/request", "tok-a", tokens
    )

    assert status == 200
    assert user_set is False, (
        "AuthenticationMiddleware resolved a bearer token on the anonymous "
        "password-reset route, so the rate limiter keys on that account instead "
        "of the client IP"
    )


@pytest.mark.asyncio
async def test_rotating_accounts_cannot_multiply_the_password_reset_budget(
    setup_ratelimit,
):
    """Six reset requests from one IP must hit one 3/hour bucket, not two."""
    policy_cache.clear_static_policy_cache()
    tokens = {"tok-a": _token(101), "tok-b": _token(202)}

    results = []
    for i in range(6):
        token = "tok-a" if i < 3 else "tok-b"
        results.append(
            await _drive("/api/v1/auth/password-reset/request", token, tokens)
        )

    statuses = [status for _user_set, status in results]
    # Before the fix: two distinct user_ids each get a fresh 3-request bucket,
    # so all six are allowed. After the fix: one shared IP bucket denies from
    # the fourth request onward (same as login/register/resend behaviour).
    assert statuses[:3] == [200, 200, 200]
    assert 429 in statuses[3:], (
        f"rotating two account tokens from one IP yielded statuses {statuses}; "
        "the strict per-IP password-reset cap was bypassed"
    )
