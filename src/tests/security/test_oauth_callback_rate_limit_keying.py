"""Anonymous OAuth login-entry routes must keep their bucket on the client IP.

``POST /api/v1/auth/oauth/{provider}/callback`` exchanges a body ``code`` +
``state`` for a session and ``GET /api/v1/auth/oauth/{provider}/login``
mints the state; neither handler reads ``request.state.user``. The callback
carries a strict per-route cap in ``DEFAULT_ROUTE_LIMITS`` (10/min). Both
routes were missing from the public-endpoint treatment the sibling anonymous
auth routes (login, register, 2FA challenge, password-reset, passkey
authenticate) already get -- they cannot be listed in the exact-path
``StaticPolicy.public_endpoints`` set because the provider is a path
segment -- so ``AuthenticationMiddleware`` still resolved a bearer token /
session cookie attached to the request and put a verified user in
``request.state``. The rate limiter then keyed the route bucket on that
``user_id`` instead of the trusted client IP.

A caller holding several throwaway accounts can rotate the Authorization
header from one source and obtain a fresh 10/min code/state-guessing budget
per account, so the strict per-IP cap never binds.

Non-vacuity: on the unfixed tree a valid token on the callback path sets
``state.user`` and twelve alternating-account requests from one IP are all
allowed (two 10-request buckets). After the fix no user is resolved, all
twelve share one IP bucket, and the eleventh request is a 429.

Run with::

    pytest -n 0 src/tests/security/test_oauth_callback_rate_limit_keying.py -q
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.api.middleware import policy_cache
from src.core.auth.models import AccountType, TokenInfo

pytestmark = pytest.mark.security

IP = "203.0.113.9"
CALLBACK_PATH = "/api/v1/auth/oauth/google/callback"
LOGIN_PATH = "/api/v1/auth/oauth/google/login"
# An authenticated sibling that must keep resolving its bearer token.
CONTROL_PATH = "/api/v1/auth/ws-ticket"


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


def _scope(path: str, method: str, token: str) -> dict:
    return {
        "type": "http",
        "method": method,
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


async def _drive(path: str, method: str, token: str, tokens: dict[str, TokenInfo]):
    """Run auth -> rate-limit middleware; return (user_set, status)."""
    from src.api.middleware.authentication import AuthenticationMiddleware
    from src.api.middleware.rate_limiting import get_user_info_from_request
    from src.core.ratelimit.middleware import RateLimitMiddlewareASGI

    scope = _scope(path, method, token)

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


@pytest.mark.asyncio
async def test_bearer_token_on_oauth_callback_does_not_resolve_a_user():
    """A valid token on the anonymous callback must not set request.state.user."""
    policy_cache.clear_static_policy_cache()
    tokens = {"tok-a": _token(101)}

    user_set, status = await _drive(CALLBACK_PATH, "POST", "tok-a", tokens)

    assert status == 200
    assert user_set is False, (
        "AuthenticationMiddleware resolved a bearer token on the anonymous "
        "OAuth callback route, so the rate limiter keys on that account "
        "instead of the client IP"
    )


@pytest.mark.asyncio
async def test_bearer_token_on_oauth_login_does_not_resolve_a_user():
    """The anonymous login-init sibling gets the same IP-keyed treatment."""
    policy_cache.clear_static_policy_cache()
    tokens = {"tok-a": _token(101)}

    user_set, status = await _drive(LOGIN_PATH, "GET", "tok-a", tokens)

    assert status == 200
    assert user_set is False


@pytest.mark.asyncio
async def test_bearer_token_on_authenticated_sibling_still_resolves():
    """Control: the exclusion is scoped to the OAuth login-entry routes."""
    policy_cache.clear_static_policy_cache()
    tokens = {"tok-a": _token(101)}

    user_set, status = await _drive(CONTROL_PATH, "POST", "tok-a", tokens)

    assert status == 200
    assert user_set is True


@pytest.mark.asyncio
async def test_rotating_accounts_cannot_multiply_the_oauth_callback_budget(
    setup_ratelimit,
):
    """Twelve callbacks from one IP must hit one bucket, not two per-account ones.

    The route cap is 10/min, so a single bucket holds 10 requests: twelve
    requests (6 per account) fit under two per-account buckets on the
    unfixed tree, but must exceed one shared IP bucket after the fix.
    """
    policy_cache.clear_static_policy_cache()
    tokens = {"tok-a": _token(101), "tok-b": _token(202)}

    results = []
    for i in range(12):
        token = "tok-a" if i % 2 == 0 else "tok-b"
        results.append(await _drive(CALLBACK_PATH, "POST", token, tokens))

    statuses = [status for _user_set, status in results]
    assert statuses[:10] == [200] * 10
    assert statuses[10:] == [429, 429], (
        f"rotating two account tokens from one IP yielded statuses {statuses}; "
        "the strict per-IP OAuth callback cap was bypassed"
    )
