"""Cross-worker coalescing on the shared-cache miss path.

In-process stubs only: the fake backend has no socket, and contention is
coordinated with asyncio/threading primitives -- no real Valkey and no sleeps.
"""

import asyncio
import json
import threading
import time

import pytest

from src.core.database.cache import base, decorators, operations
from src.core.database.cache.base import _mem_cache
from src.core.database.cache.decorators import (
    _CROSS_WORKER_CLAIM_TTL_SECONDS,
    _CROSS_WORKER_WAIT_TIMEOUT_SECONDS,
    _L1_MAX_TTL_SECONDS,
    _SWR_MAX_STALE_SECONDS,
    MAX_CACHED_VALUE_DEPTH,
    pending_background_tasks,
    reset_cache_stats_internal,
    reset_flight_state_internal,
)
from src.core.database.cache.serialization import generate_cache_key
from src.tests._conftest.waiting import wait_until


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
        self.set_calls = []  # (key, ttl) for every shared write
        self.get_calls = 0
        self.delete_calls = []
        self.on_get = None  # one-shot hook run inside a shared read

    # value tier ------------------------------------------------------------
    def get(self, key):
        self.get_calls += 1
        value = self.store.get(key)
        hook, self.on_get = self.on_get, None
        if hook is not None:
            hook()
        return value

    def get_json(self, key):
        return self.store.get(key)

    def set_json(self, key, value, ttl=None):
        self.set_calls.append((key, ttl))
        self.store[key] = value

    def delete(self, *keys):
        self.delete_calls.append(tuple(keys))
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
        # Every follower waits on the leader here, so the bound only has to be
        # longer than the leader's compute; 3s lost threads on a loaded runner
        # and silently shrank the claim count.
        assert self._sync_claim.acquire(timeout=10)
        self.claim_count += 1
        return "stoken"

    def release_lock(self, key, token):
        assert token == "stoken"
        self.release_count += 1
        self._sync_claim.release()
        return True


def _wire(monkeypatch, backend):
    for module in (decorators, operations):
        monkeypatch.setattr(module, "get_client", lambda: backend)
        monkeypatch.setattr(module, "is_available", lambda: True)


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
        t.join(timeout=10)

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
    """Poll until no sync flight remains (the refresh thread has finished)."""

    def _flights_drained() -> bool:
        with decorators._flight_lock:
            return not decorators._sync_inflight

    wait_until(
        _flights_drained,
        timeout=timeout,
        message="sync SWR refresh did not finish",
    )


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


# ---------------------------------------------------------------------------
# cross-worker invalidation: L1/L2 convergence, adoption, mirror bounds
# ---------------------------------------------------------------------------


def _deep(depth: int):
    value = {"leaf": True}
    for _ in range(depth):
        value = {"n": value}
    return value


@pytest.mark.asyncio
async def test_swr_adoption_turns_the_l1_mirror_fresh(monkeypatch):
    """Adopting a sibling's value must leave L1 fresh, not stale.

    The adopted copy used to keep the old stale deadline, so the very next
    request scheduled another refresh -- and another fleet-wide claim -- for a
    key a sibling had just refreshed.
    """
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwf_adopt_fresh",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:1")
    key = generate_cache_key(load.cache_key_prefix, "user:1")
    sibling = {"v": 99, "key": "user:1"}
    backend.store[key] = sibling
    _force_stale(key, first)

    assert await load("user:1") == first  # stale served, refresh scheduled
    await _drain_background_tasks()

    assert calls == ["user:1"]
    assert _mem_cache[key][1] == sibling
    fresh_until, stale_until = decorators._swr_meta[key]
    assert fresh_until > time.time(), "adopted mirror kept its stale deadline"
    assert stale_until - fresh_until <= _SWR_MAX_STALE_SECONDS + 1

    claims = backend.claim_count
    assert await load("user:1") == sibling
    await asyncio.sleep(0)
    assert calls == ["user:1"], "next request refreshed an already-fresh mirror"
    assert pending_background_tasks() == 0
    assert backend.claim_count == claims


@pytest.mark.asyncio
async def test_swr_adoption_mirrors_into_l1_only(monkeypatch):
    """The adopted value warms L1; the shared tier keeps the sibling's write."""
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwf_adopt_mirror",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:2")
    key = generate_cache_key(load.cache_key_prefix, "user:2")
    assert backend.set_calls == [(key, 60)]

    sibling = {"v": 7, "key": "user:2"}
    backend.store[key] = sibling
    _force_stale(key, first)

    await load("user:2")
    await _drain_background_tasks()

    assert calls == ["user:2"]
    assert backend.set_calls == [(key, 60)], "adoption re-wrote the shared tier"
    assert backend.store[key] == sibling
    assert _mem_cache[key][1] == sibling


@pytest.mark.asyncio
async def test_swr_adoption_rejects_an_unbounded_peer_value(monkeypatch):
    """An oversized/poisoned shared value is a miss, never an L1 mirror."""
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwf_adopt_poison",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:3")
    key = generate_cache_key(load.cache_key_prefix, "user:3")
    backend.store[key] = json.dumps(_deep(MAX_CACHED_VALUE_DEPTH + 4))
    _force_stale(key, first)

    assert await load("user:3") == first
    await _drain_background_tasks()

    assert calls == ["user:3", "user:3"], "unbounded peer value was adopted"
    assert _mem_cache[key][1] == {"v": 2, "key": "user:3"}


@pytest.mark.asyncio
async def test_invalidation_racing_adoption_is_not_undone(monkeypatch):
    """A mutation landing mid-adoption must not leave the value in L1."""
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwf_adopt_race",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:4")
    key = generate_cache_key(load.cache_key_prefix, "user:4")
    backend.store[key] = {"v": 50, "key": "user:4"}
    _force_stale(key, first)

    def invalidate_during_read():
        # Runs between the shared read and the L1 mirror write.
        assert operations.cache_delete(key) is True

    backend.on_get = invalidate_during_read
    await load("user:4")
    await _drain_background_tasks()

    assert key not in _mem_cache, "refresh resurrected an invalidated key"
    assert key not in decorators._swr_meta
    assert key not in backend.store

    assert await load("user:4") == {"v": 2, "key": "user:4"}
    assert calls == ["user:4", "user:4"]


@pytest.mark.asyncio
async def test_invalidation_racing_a_shared_hit_does_not_rewarm_l1(monkeypatch):
    """A shared hit must not re-install an L1 copy after a racing delete."""
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(ttl=60, l1_ttl=30, prefix="cwf_hit_race")
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:5")
    backend.store[key] = {"v": "peer", "key": "user:5"}

    def invalidate_during_read():
        assert operations.cache_delete(key) is True

    backend.on_get = invalidate_during_read
    assert await load("user:5") == {"v": "peer", "key": "user:5"}

    assert key not in _mem_cache, "shared hit re-warmed an invalidated L1 copy"
    assert key not in backend.store

    assert await load("user:5") == {"v": 1, "key": "user:5"}
    assert calls == ["user:5"]


@pytest.mark.asyncio
async def test_shared_hit_swr_mirror_is_bounded(monkeypatch):
    """The L1 mirror of a shared hit obeys both hard SWR ceilings."""
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=3600,
        l1_ttl=3600,
        stale_ttl=10_000,
        prefix="cwf_mirror_bound",
        stale_while_revalidate=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": "computed"}

    key = generate_cache_key(load.cache_key_prefix, "user:6")
    backend.store[key] = {"v": "peer"}

    assert await load("user:6") == {"v": "peer"}
    assert calls == []
    expiry, mirrored = _mem_cache[key]
    assert mirrored == {"v": "peer"}
    now = time.time()
    fresh_until, stale_until = decorators._swr_meta[key]
    assert fresh_until - now <= _L1_MAX_TTL_SECONDS + 1
    assert stale_until - fresh_until <= _SWR_MAX_STALE_SECONDS + 1
    assert expiry - now <= _L1_MAX_TTL_SECONDS + _SWR_MAX_STALE_SECONDS + 2

    # Past the stale ceiling the mirror is not served even though it is still
    # in the L1 dict: the shared tier's newer value wins.
    backend.store[key] = {"v": "peer-new"}
    _mem_cache[key] = (now + 60, {"v": "peer-old"})
    decorators._swr_meta[key] = (now - 100, now - 1)
    assert await load("user:6") == {"v": "peer-new"}
    assert calls == []
    fresh_until, stale_until = decorators._swr_meta[key]
    assert stale_until - fresh_until <= _SWR_MAX_STALE_SECONDS + 1


# ---------------------------------------------------------------------------
# claim refusal paths: falsy token, claim-backend error, sync error release
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_cross_worker_falsy_claim_reuses_value_published_while_waiting(
    monkeypatch,
):
    """A falsy claim token re-reads the shared tier before computing.

    The bounded wait expired, but the holder published during it: the waiter
    adopts that value (warming only L1) instead of recomputing, and never
    releases a claim it did not take.
    """
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(ttl=60, prefix="cwf_falsy_reuse", cross_worker_flight=True)
    async def load(key):
        calls.append(key)
        return {"v": "computed", "key": key}

    cache_key = generate_cache_key(load.cache_key_prefix, "user:9")
    sibling = {"v": "sibling", "key": "user:9"}

    async def denying_acquire(key, timeout=None, lock_timeout=None):
        # The (simulated) holder published while this worker queued.
        assert key == decorators._cross_worker_claim_key(cache_key)
        backend.store[cache_key] = sibling
        return None

    monkeypatch.setattr(backend, "aacquire_lock", denying_acquire)

    assert await load("user:9") == sibling
    assert calls == [], "falsy claim recomputed a value already published"
    assert backend.release_count == 0
    assert _mem_cache[cache_key][1] == sibling


@pytest.mark.asyncio
async def test_cross_worker_falsy_claim_without_publication_computes_locally(
    monkeypatch,
):
    """A falsy claim token with nothing published computes locally, once."""
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(ttl=60, prefix="cwf_falsy_compute", cross_worker_flight=True)
    async def load(key):
        calls.append(key)
        return {"v": "computed", "key": key}

    async def denying_acquire(key, timeout=None, lock_timeout=None):
        return None

    monkeypatch.setattr(backend, "aacquire_lock", denying_acquire)

    assert await load("user:10") == {"v": "computed", "key": "user:10"}
    assert calls == ["user:10"]
    assert backend.release_count == 0
    cache_key = generate_cache_key(load.cache_key_prefix, "user:10")
    assert backend.store[cache_key] == {"v": "computed", "key": "user:10"}


def test_sync_cross_worker_claim_error_falls_back_to_local_compute(monkeypatch):
    """A claim-backend refusal must not break the request or leak a release."""
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(ttl=60, prefix="cwf_sync_claim_error", cross_worker_flight=True)
    def load(key):
        calls.append(key)
        return {"v": "computed", "key": key}

    def broken_acquire(key, timeout=None, lock_timeout=None):
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", broken_acquire)

    assert load("user:12") == {"v": "computed", "key": "user:12"}
    assert calls == ["user:12"]
    assert backend.release_count == 0
    cache_key = generate_cache_key(load.cache_key_prefix, "user:12")
    assert backend.store[cache_key] == {"v": "computed", "key": "user:12"}


def test_sync_cross_worker_claim_released_on_compute_error_and_retry(monkeypatch):
    """The sync claim is released when the holder's compute raises."""
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    attempts = []

    @decorators.cached(ttl=60, prefix="cwf_sync_error", cross_worker_flight=True)
    def load():
        attempts.append(1)
        if len(attempts) == 1:
            raise RuntimeError("cold compute failed")
        return 42

    with pytest.raises(RuntimeError):
        load()

    assert len(attempts) == 1
    assert backend.claim_count == 1
    assert backend.release_count == 1
    assert len(backend.store) == 0  # failure is never cached

    assert load() == 42
    assert backend.claim_count == 2
    assert backend.release_count == 2
    assert len(backend.store) == 1
    assert next(iter(backend.store.values())) == 42


def test_sync_swr_refresh_adopts_sibling_value_without_recomputing(monkeypatch):
    """A sync SWR refresh takes the claim, then adopts the sibling's value."""
    backend = _FakeBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwf_swr_sync_adopt",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:11")
    key = generate_cache_key(load.cache_key_prefix, "user:11")
    assert backend.claim_count == 1

    sibling = {"v": 99, "key": "user:11"}
    backend.store[key] = sibling
    _force_stale(key, first)

    assert load("user:11") == first  # stale served, refresh scheduled
    _wait_for_sync_refresh()

    assert calls == ["user:11"], "sync refresh recomputed a published value"
    assert backend.claim_count == 2
    assert backend.release_count == 2
    assert _mem_cache[key][1] == sibling
    fresh_until, stale_until = decorators._swr_meta[key]
    assert fresh_until > time.time(), "adopted mirror kept its stale deadline"
    assert stale_until - fresh_until <= _SWR_MAX_STALE_SECONDS + 1

    assert load("user:11") == sibling
    assert calls == ["user:11"]
    assert backend.claim_count == 2
