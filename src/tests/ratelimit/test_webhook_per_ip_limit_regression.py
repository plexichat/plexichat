"""Regression: webhook requests must still be charged to the per-IP limit.

``check_rate_limit`` / ``acheck_rate_limit`` skipped both the per-user and
per-IP secondary layers whenever ``is_webhook=True``. The webhook bucket is
keyed only by ``webhook_id``, so an unauthenticated caller could rotate the
numeric id in the webhook URL (``/webhooks/1/<token>``, ``/webhooks/2/<token>``,
...) and open a brand-new bucket on every request. The only remaining cap was
the much looser global backstop, which defeated the documented per-IP limit.

The fix keeps the webhook-specific checks but always applies the secondary
user/IP layer too. An authenticated webhook request stays keyed by its user;
an unauthenticated one is keyed by the trusted client IP.
"""

import pytest

from src.core.ratelimit import RateLimitManager
from src.core.ratelimit.models import (
    BucketType,
    RateLimitAlgorithm,
    RateLimitConfig,
)
from src.core.ratelimit.storage import MemoryStorage

ROUTE = "POST /webhooks/{id}/{token}"
IP = "203.0.113.9"


def _webhook_config() -> RateLimitConfig:
    # Deliberately generous: the webhook bucket must not be what denies us.
    return RateLimitConfig(
        requests=100,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.WEBHOOK,
    )


def _ip_config() -> RateLimitConfig:
    return RateLimitConfig(
        requests=2,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.IP,
    )


def _manager() -> RateLimitManager:
    return RateLimitManager(
        storage_backend=MemoryStorage(),
        route_configs={ROUTE: _webhook_config()},
        ip_config=_ip_config(),
        enable_global_limit=False,
    )


def test_webhook_id_rotation_cannot_evade_ip_limit():
    manager = _manager()
    results = [
        manager.check_rate_limit(
            ip_address=IP, route=ROUTE, webhook_id=wid, is_webhook=True
        )
        for wid in (1, 2, 3)
    ]

    # Non-vacuity: each webhook id really would have had its own fresh bucket.
    assert results[0].bucket_key != results[1].bucket_key
    assert ":wh:1" in results[0].bucket_key
    assert ":wh:2" in results[1].bucket_key

    assert [r.allowed for r in results] == [True, True, False]
    assert results[-1].bucket_type is BucketType.IP
    assert f":ip:{IP}" in results[-1].bucket_key


@pytest.mark.asyncio
async def test_async_webhook_id_rotation_cannot_evade_ip_limit():
    manager = _manager()
    results = [
        await manager.acheck_rate_limit(
            ip_address=IP, route=ROUTE, webhook_id=wid, is_webhook=True
        )
        for wid in (10, 11, 12)
    ]

    assert results[0].bucket_key != results[1].bucket_key
    assert [r.allowed for r in results] == [True, True, False]
    assert results[-1].bucket_type is BucketType.IP
    assert f":ip:{IP}" in results[-1].bucket_key


def test_authenticated_webhook_is_charged_to_user_limit():
    user_config = RateLimitConfig(
        requests=1,
        window_seconds=60.0,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        scope=BucketType.USER,
    )
    manager = RateLimitManager(
        storage_backend=MemoryStorage(),
        route_configs={ROUTE: _webhook_config()},
        user_config=user_config,
        enable_global_limit=False,
    )

    first = manager.check_rate_limit(
        user_id=77, ip_address=IP, route=ROUTE, webhook_id=1, is_webhook=True
    )
    # Different IP and different webhook id must not open a fresh user budget.
    second = manager.check_rate_limit(
        user_id=77,
        ip_address="203.0.113.10",
        route=ROUTE,
        webhook_id=2,
        is_webhook=True,
    )

    assert first.allowed
    assert not second.allowed
    assert second.bucket_type is BucketType.USER
    assert ":u:77" in second.bucket_key
