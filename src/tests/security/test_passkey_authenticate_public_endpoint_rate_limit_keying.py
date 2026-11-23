"""Anonymous passkey-authentication routes must not key limiters on a token.

``POST /auth/passkeys/options/authenticate`` and ``POST /auth/passkeys/authenticate``
are login-entry endpoints: they take a username / challenge id and credential
from an *unauthenticated* caller and never read ``request.state.user``. Both
carry a strict decorator rate limit (10/min and 5/min). They were missing from
``StaticPolicy.public_endpoints``, so ``AuthenticationMiddleware`` still resolved
any bearer token or session cookie attached to the request and put a verified
user in ``request.state``. The rate-limit decorator keys its per-route bucket on
that principal, so a caller holding several throwaway accounts could rotate the
Authorization header and obtain a fresh 5/minute brute-force budget per account
from a single source.

Fix: mark both anonymous passkey routes public so their caps stay on the trusted
client IP (the same treatment login, register, resend-verification and the
password-reset / 2FA challenge routes already get).

Non-vacuity: on the unfixed tree the middleware sets ``state.user`` for a valid
token on this path, and six requests from one IP alternating between two account
tokens are all allowed (two independent 5-request buckets). After the fix no
user is resolved and the single shared bucket denies from the sixth request.

Run with::

    pytest src/tests/security/test_passkey_authenticate_public_endpoint_rate_limit_keying.py -q -n 0
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.api.middleware import policy_cache
from src.core.auth.models import AccountType, TokenInfo

pytestmark = pytest.mark.security

IP = "203.0.113.44"
PATH = "/api/v1/auth/passkeys/authenticate"
OPTIONS_PATH = "/api/v1/auth/passkeys/options/authenticate"
# Matches ``@rate_limit(requests=5, window_seconds=60)`` on passkey_authenticate.
ROUTE_KEY = "decorator:POST /api/v1/auth/passkeys/authenticate"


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


def _rate_limit_config():
    from src.core.ratelimit.models import (
        BucketType,
        RateLimitAlgorithm,
        RateLimitConfig,
    )

    return RateLimitConfig(
        requests=5,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        scope=BucketType.ROUTE,
    )


async def _drive(path: str, token: str, tokens: dict[str, TokenInfo], ratelimit):
    """Run auth middleware, then the decorator's exact limiter query.

    Returns ``(user_set, allowed)``. The limiter call mirrors the
    ``rate_limit`` decorator: it takes ``user_id`` from ``request.state.user``
    (via ``resolve_credential_principal``) and charges the same namespaced route
    bucket with the same override config.
    """
    from src.api.middleware.authentication import AuthenticationMiddleware
    from src.core.ratelimit.manager.principals import resolve_credential_principal

    scope = _scope(path, token)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def noop_app(_scope, _receive, _send):
        return None

    with (
        patch("src.api.is_self_test_request", return_value=False),
        patch("src.api.get_auth", return_value=_auth_for(tokens)),
        patch("src.api.get_db", return_value=None),
    ):
        await AuthenticationMiddleware(noop_app)(scope, receive, _send_dummy)

    user = scope["state"].get("user")
    user_id = resolve_credential_principal(user) if user else None
    result = await ratelimit.acheck_rate_limit(
        user_id=user_id,
        route=ROUTE_KEY,
        override_config=_rate_limit_config(),
    )
    return user is not None, result.allowed


async def _send_dummy(_message):
    return None


def test_anonymous_passkey_routes_are_declared_public():
    """Root cause: both login-entry passkey routes must be in public_endpoints."""
    policy_cache.clear_static_policy_cache()
    policy = policy_cache.get_static_policy()
    prefix = policy.api_prefix

    # Control: a sibling anonymous auth route is already public.
    assert f"{prefix}/auth/login" in policy.public_endpoints

    assert f"{prefix}/auth/passkeys/options/authenticate" in policy.public_endpoints
    assert f"{prefix}/auth/passkeys/authenticate" in policy.public_endpoints


@pytest.mark.asyncio
async def test_valid_bearer_token_on_passkey_authenticate_does_not_resolve_user():
    """A token attached to an anonymous login route must not set state.user."""
    policy_cache.clear_static_policy_cache()
    tokens = {"tok-a": _token(101)}

    async def _probe(ratelimit):
        return await _drive(PATH, "tok-a", tokens, ratelimit)

    # The middleware behaviour is independent of the limiter; drive it with a
    # stub limiter object for this assertion.
    class _NoopLimiter:
        async def acheck_rate_limit(self, **kwargs):
            return SimpleNamespace(allowed=True)

    user_set, _ = await _probe(_NoopLimiter())

    assert user_set is False, (
        "AuthenticationMiddleware resolved a bearer token on the anonymous "
        "passkey-authentication route, so the decorator keys its brute-force "
        "bucket on that account instead of the client IP"
    )


@pytest.mark.asyncio
async def test_rotating_accounts_cannot_multiply_the_passkey_budget(setup_ratelimit):
    """Six challenges from one IP with two tokens must share one 5/min bucket."""
    policy_cache.clear_static_policy_cache()
    tokens = {"tok-a": _token(101), "tok-b": _token(202)}

    results = []
    for i in range(6):
        token = "tok-a" if i < 3 else "tok-b"
        results.append(await _drive(PATH, token, tokens, setup_ratelimit))

    statuses = ["allowed" if allowed else "limited" for _user_set, allowed in results]
    # Before the fix: two distinct user_ids each get a fresh 5-request bucket,
    # so all six are allowed. After the fix: one shared bucket denies the sixth.
    assert all(allowed for _user_set, allowed in results[:5]), statuses
    assert results[5][1] is False, (
        f"rotating two account tokens from one IP yielded {statuses}; "
        "the strict per-IP passkey-authentication cap was bypassed"
    )
