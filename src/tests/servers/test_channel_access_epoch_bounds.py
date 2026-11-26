"""Regression: RBAC epoch registries must not grow without bound.

``ChannelAccessCache._server_epochs`` / ``_user_epochs`` used to be plain
``dict`` objects that gained one entry per distinct server and per distinct
(server, user) pair that ever saw an RBAC mutation, with no eviction path at
all. Under sustained mutations that is an unbounded, process-lifetime
accumulation in a request cache. The registries are now hard-capped LRUs;
these tests pin the cap and prove that eviction cannot revive a decision made
under an evicted epoch (fail-closed invalidation is preserved).
"""

from src.core.servers.channel_access_cache import ChannelAccessCache


class _Clock:
    """Manually advanced monotonic clock for deterministic expiry."""

    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def test_epoch_registries_are_hard_capped():
    cache = ChannelAccessCache(
        max_entries=16, ttl_seconds=1000.0, clock=_Clock(), max_epoch_entries=8
    )
    for i in range(2000):
        cache.bump(server_id=10_000 + i, user_id=20_000 + i)

    assert len(cache._server_epochs) <= 8
    assert len(cache._user_epochs) <= 8
    assert cache.stats()["max_epoch_entries"] == 8
    assert cache.stats()["epoch_evictions"] > 0


def test_epoch_eviction_does_not_revive_a_stale_grant():
    cache = ChannelAccessCache(
        max_entries=64, ttl_seconds=1000.0, clock=_Clock(), max_epoch_entries=2
    )
    cache.bump(1, 1)
    cache.put(1, 1, 500, "channels.view", True)
    assert cache.get(1, 1, 500, "channels.view") is True

    # Push the resident (server, user) epochs out of the capped LRUs.
    for i in range(10):
        cache.bump(100 + i, 200 + i)

    assert 1 not in cache._server_epochs
    assert (1, 1) not in cache._user_epochs
    assert cache.get(1, 1, 500, "channels.view") is None


def test_bump_still_retires_decisions_when_epoch_registry_is_saturated():
    cache = ChannelAccessCache(
        max_entries=64, ttl_seconds=1000.0, clock=_Clock(), max_epoch_entries=1
    )
    cache.put(1, 2, 300, "channels.view", True)
    assert cache.get(1, 2, 300, "channels.view") is True
    before = cache.version(1, 2)

    cache.bump(1, 2)

    assert cache.version(1, 2) != before
    assert cache.get(1, 2, 300, "channels.view") is None
