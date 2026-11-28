"""SCALE-132: @cached() shared TTL must be absolute, not refreshed on reads.

A Valkey cache HIT used to call ``_store``, which re-wrote the shared key with
a full fresh TTL.  A frequently-read key therefore never expired and stale
data lived fleet-wide forever whenever an invalidation raced or failed on one
worker.  These in-process stub tests prove the shared TTL is installed only by
a real (re)compute write, while the intended local-L1 warming on a hit is
preserved.  No real Valkey and no sleeps are used.
"""

import asyncio
import itertools

from src.core.database.cache import decorators as dec
from src.core.database.cache.base import _mem_cache
from src.core.database.cache.decorators import reset_flight_state_internal
from src.core.database.cache.serialization import generate_cache_key


class FakeValkey:
    """Minimal dict-backed, in-process stand-in for the shared client."""

    def __init__(self):
        self.store = {}
        self.set_calls = []  # (key, ttl) for every shared write
        self.get_calls = 0

    def get(self, key):
        self.get_calls += 1
        return self.store.get(key)

    def get_json(self, key):
        return self.store.get(key)

    def set_json(self, key, value, ttl=None):
        self.set_calls.append((key, ttl))
        self.store[key] = value
        return True


def _wire(monkeypatch):
    fake = FakeValkey()
    monkeypatch.setattr(dec, "get_client", lambda: fake)
    monkeypatch.setattr(dec, "is_available", lambda: True)
    _mem_cache.clear()
    reset_flight_state_internal()
    return fake


def test_shared_ttl_is_not_refreshed_on_sync_reads(monkeypatch):
    fake = _wire(monkeypatch)
    counter = itertools.count()

    @dec.cached(ttl=60, prefix="scale132_abs_ttl_sync")
    def load(n):
        return {"v": next(counter), "n": n}

    first = load(1)
    key = generate_cache_key(load.cache_key_prefix, 1)
    assert first == {"v": 0, "n": 1}
    # Cold compute installs the shared key with the configured TTL exactly once.
    assert len(fake.set_calls) == 1
    assert fake.set_calls[0] == (key, 60)

    gets_after_cold = fake.get_calls
    for _ in range(5):
        assert load(1) == first

    # Repeated hits were served from the shared tier...
    assert fake.get_calls >= gets_after_cold + 5
    # ...but MUST NOT reset the shared key's TTL (no additional writes).
    assert len(fake.set_calls) == 1, "a cache hit re-wrote the shared key"
    assert first["v"] == 0, "a hit recomputed the value"

    # A genuine miss (shared key gone) installs a fresh TTL again.
    fake.store.pop(key, None)
    second = load(1)
    assert second == {"v": 1, "n": 1}
    assert len(fake.set_calls) == 2
    assert fake.set_calls[1] == (key, 60)


def test_shared_ttl_is_not_refreshed_on_async_reads(monkeypatch):
    fake = _wire(monkeypatch)
    counter = itertools.count()

    @dec.cached(ttl=30, prefix="scale132_abs_ttl_async")
    async def load(n):
        return {"v": next(counter), "n": n}

    first = asyncio.run(load(2))
    assert len(fake.set_calls) == 1
    assert fake.set_calls[0][1] == 30

    for _ in range(4):
        assert asyncio.run(load(2)) == first

    assert len(fake.set_calls) == 1, "an async cache hit re-wrote the shared key"
    assert first["v"] == 0


def test_shared_hit_still_warms_local_l1(monkeypatch):
    """Preserve the intended reason the hit path called _store at all."""
    fake = _wire(monkeypatch)

    @dec.cached(ttl=60, prefix="scale132_l1_warm")
    def load(n):
        return {"v": n}

    load(3)
    key = generate_cache_key(load.cache_key_prefix, 3)
    assert key in _mem_cache

    # Drop only the local L1; the next call is a genuine shared-cache hit.
    _mem_cache.clear()
    assert load(3) == {"v": 3}
    assert key in _mem_cache, "shared hit no longer warms the local L1 copy"
    assert len(fake.set_calls) == 1, "shared hit reset the TTL while warming L1"
