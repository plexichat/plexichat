"""Anonymous decorator rate-limit buckets must be per trusted client IP.

``@rate_limit`` / ``@custom_rate_limit`` charged their route bucket with only
``user_id``. Public login-entry routes resolve no user, so the manager saw
``normalise_principal(None, None)`` and built a key with no principal at all:
every anonymous caller on every address shared ONE strict bucket. A single
actor could spend its whole budget and 429 every other client. The decorators
now hand the trusted client IP to the limiter, matching the documented
"IP-based limiting for unauthenticated requests" invariant. Authenticated
buckets stay keyed on the verified user id.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException, Request

pytestmark = pytest.mark.security


def _request(ip: str, *, user_id: int | None = None) -> Request:
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/v1/auth/passkeys/authenticate",
        "headers": [(b"host", b"testserver")],
        "query_string": b"",
        "scheme": "http",
        "server": ("testserver", 80),
        "client": (ip, 12345),
        "state": {},
    }
    request = Request(scope)
    if user_id is not None:
        request.state.user = SimpleNamespace(
            user_id=user_id, token_type="user", permissions={}
        )
    return request


def _handler():
    from src.core.ratelimit.decorators import rate_limit

    @rate_limit(requests=2, window_seconds=60)
    async def handler(request: Request):
        return "ok"

    return handler


async def _drive(handler, ip: str, *, user_id: int | None = None) -> str:
    try:
        await handler(_request(ip, user_id=user_id))
    except HTTPException as exc:
        return f"limited:{exc.status_code}"
    return "allowed"


@pytest.mark.asyncio
async def test_anonymous_decorator_budget_is_per_client_ip(setup_ratelimit):
    """One IP exhausting its 2/min cap must not deny a different IP."""
    handler = _handler()
    statuses = []
    for ip in ("203.0.113.10", "203.0.113.10", "203.0.113.10", "203.0.113.11"):
        statuses.append(await _drive(handler, ip))
    assert statuses == ["allowed", "allowed", "limited:429", "allowed"], statuses


@pytest.mark.asyncio
async def test_authenticated_decorator_budget_ignores_ip_rotation(setup_ratelimit):
    """A verified user keeps one bucket across X-Forwarded-For rotations."""
    handler = _handler()
    statuses = []
    for ip in ("198.51.100.10", "198.51.100.10", "198.51.100.11"):
        statuses.append(await _drive(handler, ip, user_id=77))
    assert statuses == ["allowed", "allowed", "limited:429"], statuses
