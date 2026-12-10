"""The public QR endpoint must keep its strict per-IP route cap.

``/qr`` is a public, anonymous, CPU-heavy route (image rendering in a thread
pool) with a strict per-IP cap in ``DEFAULT_ROUTE_LIMITS``: 20/min plus a burst
of 5. Two wiring gaps let a caller evade it:

* ``extract_route_info`` leaves the ``/api/v1`` prefix on unknown paths, so the
  canonical route ``GET /api/v1/qr`` never matched the config key ``GET /qr``;
  the looser generic default (60/30s, burst 10) applied instead.
* ``/qr`` was missing from ``StaticPolicy.public_endpoints``, so an attached
  bearer token resolved a user and the route bucket was keyed per account:
  rotating throwaway accounts multiplied the cap.

Non-vacuity: with two alternating account tokens, 30 requests from one IP are
all allowed on the unfixed tree (two per-account buckets under the looser
default), while after the fix they share one IP bucket and the 26th is denied.

Run with::

    pytest -n 0 src/tests/security/test_qr_rate_limit_keying.py -q
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.api.middleware import policy_cache
from src.core.auth.models import AccountType, TokenInfo
from src.core.ratelimit.middleware import extract_route_info

pytestmark = pytest.mark.security

IP = "203.0.113.9"
PATH = "/api/v1/qr"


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
        "method": "GET",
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


def test_qr_route_is_public():
    """Root cause: this open anonymous route must be in public_endpoints."""
    policy_cache.clear_static_policy_cache()
    policy = policy_cache.get_static_policy()
    prefix = policy.api_prefix

    # Controls: sibling open anonymous routes are already public.
    for name in ("health", "status"):
        assert f"{prefix}/{name}" in policy.public_endpoints

    assert f"{prefix}/qr" in policy.public_endpoints


def test_qr_request_path_maps_to_its_route_config():
    """The canonical route must equal the DEFAULT_ROUTE_LIMITS key."""
    from src.core.ratelimit.config import DEFAULT_ROUTE_LIMITS

    route, _, _ = extract_route_info(PATH, "GET")
    assert route in DEFAULT_ROUTE_LIMITS, (
        f"canonical route {route!r} has no configured limit; the strict QR "
        "cap is silently replaced by the generic default"
    )


@pytest.mark.asyncio
async def test_bearer_token_on_qr_does_not_resolve_a_user():
    """A token on this open route must not switch the bucket to per-account."""
    policy_cache.clear_static_policy_cache()
    tokens = {"tok-a": _token(101)}

    user_set, status = await _drive(PATH, "tok-a", tokens)

    assert status == 200
    assert user_set is False, (
        "AuthenticationMiddleware resolved a bearer token on the public QR "
        "route, so the rate limiter keys on that account instead of the IP"
    )


@pytest.mark.asyncio
async def test_rotating_accounts_cannot_multiply_the_qr_budget(setup_ratelimit):
    """Thirty QR renders from one IP must hit one 25-request bucket.

    The QR cap is 20/min with burst 5, so a single bucket holds 25 requests.
    On the unfixed tree two alternating accounts each get their own bucket
    under the looser generic default, so all thirty are allowed.
    """
    policy_cache.clear_static_policy_cache()
    tokens = {"tok-a": _token(101), "tok-b": _token(202)}

    results = []
    for i in range(30):
        token = "tok-a" if i % 2 == 0 else "tok-b"
        results.append(await _drive(PATH, token, tokens))

    statuses = [status for _user_set, status in results]
    assert statuses[:25] == [200] * 25, statuses
    assert 429 in statuses[25:], (
        f"rotating two account tokens from one IP yielded statuses {statuses}; "
        "the strict per-IP QR cap was bypassed"
    )
