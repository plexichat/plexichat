"""SEC-131 regression: malformed IP sources share ONE rate-limit bucket.

``normalise_ip_address`` used to return an unparseable-but-bounded string
verbatim. A client behind a trusted proxy controls the textual source carried
in X-Forwarded-For, so rotating junk strings minted a fresh bucket on every
request and multiplied the anonymous budget without bound. Every malformed
source must fold onto the single ``INVALID_IP_PRINCIPAL`` sentinel.
"""

import pytest

from src.core.ratelimit.manager.core import RateLimitManager
from src.core.ratelimit.manager.principals import (
    INVALID_IP_PRINCIPAL,
    normalise_ip_address,
)
from src.core.ratelimit.models import RateLimitAlgorithm, RateLimitConfig

pytestmark = pytest.mark.ratelimit


def _manager() -> RateLimitManager:
    cfg = RateLimitConfig(
        requests=2,
        window_seconds=60,
        burst=0,
        algorithm=RateLimitAlgorithm.FIXED_WINDOW,
    )
    return RateLimitManager(
        route_configs={"GET /t": cfg},
        ip_config=cfg,
        enable_global_limit=False,
    )


def test_malformed_ip_spellings_share_one_bucket():
    junk = (
        "junk-1",
        "not-an-ip",
        "999.999.999.999",
        "a completely different garbage value",
    )
    assert {normalise_ip_address(v) for v in junk} == {INVALID_IP_PRINCIPAL}

    manager = _manager()
    results = [manager.check_rate_limit(ip_address=v, route="GET /t") for v in junk]
    # Two free slots, then every rotation of the malformed source is denied.
    assert [r.allowed for r in results] == [True, True, False, False]
    assert len({r.bucket_key for r in results if not r.allowed}) == 1


def test_malformed_ip_shares_sentinel_with_oversized_source():
    oversized = "x" * 65
    assert normalise_ip_address(oversized) == INVALID_IP_PRINCIPAL
    assert normalise_ip_address("junk-2") == normalise_ip_address(oversized)

    manager = _manager()
    results = [
        manager.check_rate_limit(ip_address=v, route="GET /t")
        for v in (oversized, "junk-2", "junk-3")
    ]
    # All three malformed spellings hit the same sentinel bucket: two pass,
    # the third is denied, and every result carries one identical bucket key.
    assert [r.allowed for r in results] == [True, True, False]
    denied = [r for r in results if not r.allowed]
    assert len({r.bucket_key for r in denied}) == 1
