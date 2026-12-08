"""Cross-worker coalescing on the shared-cache miss path.

In-process stubs only: the fake backend has no socket, and contention is
coordinated with asyncio/threading primitives -- no real Valkey and no sleeps.
"""

import asyncio
import threading
import time

import pytest

from src.core.database.cache import base, decorators
from src.core.database.cache.base import _mem_cache
from src.core.database.cache.decorators import (
    _CROSS_WORKER_CLAIM_TTL_SECONDS,
    _CROSS_WORKER_WAIT_TIMEOUT_SECONDS,
    reset_cache_stats_internal,
    reset_flight_state_internal,
)
from src.core.database.cache.serialization import generate_cache_key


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
    await started.wait()  # leader is inside the compute, holding the claim
    gate.set()  # leader publishes and releases; followers reuse it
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


async def _drain_background_tasks() -> None:
    """Let scheduled async refreshes finish before asserting on the tier."""
    for _ in range(5):
        tasks = list(decorators._background_tasks)
        if not tasks:
            return
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.sleep(0)


def _force_stale(key: str, value, *, fresh_age: int = 1, stale_for: int = 10) -> None:
    """Move a warmed L1 entry into its SWR window without sleeping."""
    now = time.time()
    _mem_cache[key] = (now + 60, value)
    decorators._swr_meta[key] = (now - fresh_age, now + stale_for)


@pytest.mark.asyncio
async def test_swr_refresh_takes_cross_worker_claim(monkeypatch):
    """A stale L1 hit must refresh under the fleet-wide claim, not per worker.

    Without the claim every worker holding a stale copy recomputes the same
    key at once -- the exact stampede ``cross_worker_flight`` exists to stop.
    """
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwf_swr_claim",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:1")
    key = generate_cache_key(load.cache_key_prefix, "user:1")
    assert backend.claim_count == 1
    assert first == {"v": 1, "key": "user:1"}

    # The shared copy is gone, so the refresh has to recompute. Force the L1
    # copy into its stale window.
    backend.store.pop(key, None)
    _force_stale(key, first)
    assert await load("user:1") == first  # stale served immediately
    await _drain_background_tasks()

    assert calls == ["user:1", "user:1"]
    assert backend.claim_count == 2, "SWR refresh bypassed the cross-worker claim"
    assert backend.release_count == 2
    assert key in backend.store


def _wait_for_sync_refresh(timeout: float = 3.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with decorators._flight_lock:
            if not decorators._sync_inflight:
                return
        time.sleep(0.005)
    raise AssertionError("sync SWR refresh did not finish")


def test_sync_swr_refresh_takes_cross_worker_claim(monkeypatch):
    """The sync SWR refresh takes the same fleet-wide claim."""
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwf_swr_sync_claim",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:3")
    key = generate_cache_key(load.cache_key_prefix, "user:3")
    assert backend.claim_count == 1

    backend.store.pop(key, None)
    _force_stale(key, first)
    assert load("user:3") == first  # stale served immediately
    _wait_for_sync_refresh()

    assert calls == ["user:3", "user:3"]
    assert backend.claim_count == 2, "sync SWR refresh bypassed the claim"
    assert backend.release_count == 2


@pytest.mark.asyncio
async def test_swr_refresh_adopts_a_value_another_worker_published(monkeypatch):
    """If a sibling worker already refreshed the key, do not recompute it."""
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwf_swr_adopt",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:2")
    key = generate_cache_key(load.cache_key_prefix, "user:2")

    # Another worker refreshed the shared entry while our L1 copy aged out.
    backend.store[key] = {"v": 99, "key": "user:2"}
    _force_stale(key, first)
    await load("user:2")
    await _drain_background_tasks()

    assert calls == ["user:2"], "refresh recomputed a value already published"
    assert _mem_cache[key][1] == {"v": 99, "key": "user:2"}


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
