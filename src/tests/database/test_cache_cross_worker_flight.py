"""Cross-worker coalescing on the shared-cache miss path.

In-process stubs only: the fake backend has no socket, and contention is
coordinated with asyncio/threading primitives -- no real Valkey and no sleeps.
"""

import asyncio
import threading

import pytest

from src.core.database.cache import base, decorators
from src.core.database.cache.base import _mem_cache
from src.core.database.cache.decorators import (
    _CROSS_WORKER_CLAIM_TTL_SECONDS,
    _CROSS_WORKER_WAIT_TIMEOUT_SECONDS,
    reset_cache_stats_internal,
    reset_flight_state_internal,
)


@pytest.fixture(autouse=True)
def _isolate():
    def _clear():
        _mem_cache.clear()
        base._mem_cache_sizes.clear()
        base._mem_cache_total_bytes = 0
        reset_cache_stats_internal()
        reset_flight_state_internal()

    _clear()
    yield
    _clear()


class _FakeBackend:
    """Value tier + token-guarded claim, with no network and no sleeping."""

    def __init__(self):
        self.store = {}
        self._async_claim = asyncio.Lock()
        self._sync_claim = threading.Lock()
        self.claim_count = 0
        self.release_count = 0

    # value tier ------------------------------------------------------------
    def get(self, key):
        return self.store.get(key)

    def get_json(self, key):
        return self.store.get(key)

    def set_json(self, key, value, ttl=None):
        self.store[key] = value

    def delete(self, *keys):
        for k in keys:
            self.store.pop(k, None)
        return len(keys)

    # async claim -----------------------------------------------------------
    async def aacquire_lock(self, key, timeout=None, lock_timeout=None):
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        await self._async_claim.acquire()
        self.claim_count += 1
        return "atoken"

    async def arelease_lock(self, key, token):
        assert token == "atoken"
        self.release_count += 1
        self._async_claim.release()
        return True

    # sync claim ------------------------------------------------------------
    def acquire_lock(self, key, timeout=None, lock_timeout=None):
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        assert self._sync_claim.acquire(timeout=3)
        self.claim_count += 1
        return "stoken"

    def release_lock(self, key, token):
        assert token == "stoken"
        self.release_count += 1
        self._sync_claim.release()
        return True


def _wire(monkeypatch, backend):
    monkeypatch.setattr(decorators, "get_client", lambda: backend)
    monkeypatch.setattr(decorators, "is_available", lambda: True)


@pytest.mark.asyncio
async def test_async_fleet_wide_miss_computes_once_and_reuses(monkeypatch):
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(ttl=60, prefix="cwf_async", cross_worker_flight=True)
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    tasks = [asyncio.create_task(load("user:42")) for _ in range(8)]
    await started.wait()   # leader is inside the compute, holding the claim
    gate.set()             # leader publishes and releases; followers reuse it
    results = await asyncio.gather(*tasks)

    assert len(calls) == 1
    assert backend.claim_count == 8
    assert backend.release_count == 8
    assert len(backend.store) == 1
    assert next(iter(backend.store.values()))["v"] == 1
    assert results[0]["v"] == 1
    assert results[7]["v"] == 1


def test_sync_fleet_wide_miss_computes_once_and_reuses(monkeypatch):
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []
    started = threading.Event()
    gate = threading.Event()
    results = []

    @decorators.cached(ttl=60, prefix="cwf_sync", cross_worker_flight=True)
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return len(calls)

    def worker():
        results.append(load("user:7"))

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    assert started.wait(timeout=3)
    gate.set()
    for t in threads:
        t.join(timeout=3)

    assert len(calls) == 1
    assert backend.claim_count == 6
    assert backend.release_count == 6
    assert len(backend.store) == 1
    assert next(iter(backend.store.values())) == 1
    assert results[0] == 1
    assert results[5] == 1


@pytest.mark.asyncio
async def test_claim_released_on_compute_error_and_next_call_retries(monkeypatch):
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    attempts = []

    @decorators.cached(ttl=60, prefix="cwf_error", cross_worker_flight=True)
    async def load():
        attempts.append(1)
        if len(attempts) == 1:
            raise RuntimeError("cold compute failed")
        return 42

    with pytest.raises(RuntimeError):
        await load()

    assert len(attempts) == 1
    assert backend.claim_count == 1
    assert backend.release_count == 1
    assert len(backend.store) == 0  # failure is never cached

    assert await load() == 42
    assert backend.claim_count == 2
    assert backend.release_count == 2
    assert len(backend.store) == 1
    assert next(iter(backend.store.values())) == 42
