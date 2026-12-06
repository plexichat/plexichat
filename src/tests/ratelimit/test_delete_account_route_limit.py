"""``DELETE /users/@me`` is a password + TOTP step-up and must be capped.

``DeletionMixin.schedule_account_deletion`` verifies the caller's password
before any shared attempt budget is charged (the TOTP half is charged only
afterwards), yet the route had no dedicated per-route limit: it inherited the
generic 60/30s default plus the very loose per-user layer. A caller holding a
stolen session could therefore run an online password oracle against the
account at the generic rate. Pin the strict envelope (mirroring the PATCH
method on the same path) and prove the middleware actually enforces it.
"""

from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.core import ratelimit
from src.core.ratelimit import RateLimitMiddleware
from src.core.ratelimit.config import get_default_config, get_route_config
from src.core.ratelimit.models import BucketType, RateLimitAlgorithm
from src.core.ratelimit.storage import MemoryStorage


def test_delete_account_route_has_strict_guess_budget():
    """The deletion step-up carries the same strict envelope as PATCH."""
    config = get_route_config("DELETE /users/@me")

    assert config is not None
    assert config.requests == 2
    assert config.window_seconds == 60.0
    assert config.burst == 0
    assert config.algorithm == RateLimitAlgorithm.FIXED_WINDOW
    assert config.scope == BucketType.USER
    assert config.hourly_limit == 20


def _drive_delete_requests(route_configs=None, count=3):
    """Run ``count`` DELETE /users/@me requests through the real middleware."""
    ratelimit._manager = None
    ratelimit._setup_complete = False
    ratelimit.setup(
        storage_backend=MemoryStorage(),
        route_configs=route_configs,
        enable_global_limit=False,
    )
    app = FastAPI()
    app.add_middleware(RateLimitMiddleware)

    @app.delete("/api/v1/users/@me")
    async def delete_me():
        return {"status": "ok"}

    try:
        client = TestClient(app)
        return [client.delete("/api/v1/users/@me").status_code for _ in range(count)]
    finally:
        ratelimit._manager = None
        ratelimit._setup_complete = False


def test_delete_account_route_blocks_third_request():
    """Two attempts fit the strict budget; the third is refused."""
    assert _drive_delete_requests() == [200, 200, 429]


def test_generic_default_would_not_block_third_request():
    """Non-vacuity: without the strict entry the same burst is allowed.

    The 429 above therefore comes from the deletion route's own cap, not from
    the incidental per-IP or global layers.
    """
    generic = {"DELETE /users/@me": get_default_config()}

    assert _drive_delete_requests(route_configs=generic) == [200, 200, 200]
