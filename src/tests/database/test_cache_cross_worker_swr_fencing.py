"""Cross-worker SWR claim adoption/fencing after the single-flight sweep.

In-process stubs only: the fake backend mirrors the real lock mixin's
token guard (a release frees the claim only for the token that acquired
it) and contention/refreshes are coordinated with asyncio/threading
primitives -- no real Valkey and no sleeps.

Covered here, beyond ``test_cache_cross_worker_flight``: SWR refreshes
whose fleet-wide claim is *refused* (falsy token) -- adopting a sibling
publication or computing locally, on both the async and sync paths;
token-guarded release fencing when a claim is superseded mid-compute;
a release whose backend call raises; generation fencing discarding a
*computing* (not merely adopting) SWR refresh while still releasing its
claim; and a failing SWR refresh leaving the stale copy servable for a
successful retry.
"""

import asyncio
import time

import pytest

from src.core.database.cache import base, decorators, operations
from src.core.database.cache.base import _mem_cache
from src.core.database.cache.decorators import (
    _CROSS_WORKER_CLAIM_TTL_SECONDS,
    _CROSS_WORKER_WAIT_TIMEOUT_SECONDS,
    _SWR_MAX_STALE_SECONDS,
    pending_background_tasks,
    reset_cache_stats_internal,
    reset_flight_state_internal,
)
from src.core.database.cache.serialization import generate_cache_key
from src.tests._conftest.waiting import wait_until, wait_until_async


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


class _TokenGuardBackend:
    """Value tier + token-guarded claim, with no network and no sleeping.

    ``holders`` maps claim key -> owning token, exactly like the shared
    tier's ``SET NX`` + compare-and-delete release script: a release
    frees the claim only when presented with the current holder's token.
    """

    def __init__(self):
        self.store = {}
        self.set_calls = []  # (key, ttl) for every shared write
        self.holders = {}
        self.issued_tokens = []
        self.acquire_attempts = 0
        self.release_attempts = []  # (key, token) for every release presented
        self.deny_async = False
        self.deny_sync = False
        self.fail_release_async = False
        self.fail_release_sync = False
        self._seq = 0

    # value tier ------------------------------------------------------------
    def get(self, key):
        return self.store.get(key)

    def get_json(self, key):
        return self.store.get(key)

    def set_json(self, key, value, ttl=None):
        self.set_calls.append((key, ttl))
        self.store[key] = value

    def delete(self, *keys):
        for k in keys:
            self.store.pop(k, None)
        return len(keys)

    # claim tier ------------------------------------------------------------
    def _issue(self, key):
        self._seq += 1
        token = f"tok-{self._seq}"
        self.holders[key] = token
        self.issued_tokens.append(token)
        return token

    def _release(self, key, token):
        self.release_attempts.append((key, token))
        if self.holders.get(key) != token:
            return False  # superseded holder: must not free a peer's claim
        del self.holders[key]
        return True

    async def aacquire_lock(self, key, timeout=None, lock_timeout=None):
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        self.acquire_attempts += 1
        if self.deny_async:
            return None
        return self._issue(key)

    async def arelease_lock(self, key, token):
        if self.fail_release_async:
            self.release_attempts.append((key, token))
            raise RuntimeError("release backend down")
        return self._release(key, token)

    def acquire_lock(self, key, timeout=None, lock_timeout=None):
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        self.acquire_attempts += 1
        if self.deny_sync:
            return None
        return self._issue(key)

    def release_lock(self, key, token):
        if self.fail_release_sync:
            self.release_attempts.append((key, token))
            raise RuntimeError("release backend down")
        return self._release(key, token)


def _wire(monkeypatch, backend):
    for module in (decorators, operations):
        monkeypatch.setattr(module, "get_client", lambda: backend)
        monkeypatch.setattr(module, "is_available", lambda: True)


async def _drain_background_tasks() -> None:
    """Let scheduled async refreshes finish before asserting on the tier."""
    for _ in range(5):
        tasks = list(decorators._background_tasks)
        if not tasks:
            return
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.sleep(0)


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


def _force_stale(key: str, value, *, fresh_age: int = 1, stale_for: int = 10) -> None:
    """Move a warmed L1 entry into its SWR window without sleeping."""
    now = time.time()
    _mem_cache[key] = (now + 60, value)
    decorators._swr_meta[key] = (now - fresh_age, now + stale_for)


# ---------------------------------------------------------------------------
# SWR refresh under a refused (falsy-token) cross-worker claim
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_swr_refresh_falsy_claim_adopts_without_compute_or_release(
    monkeypatch,
):
    """A refused claim on the refresh path adopts the sibling publication.

    The cold-miss falsy path is covered in the sibling test module; the
    SWR refresh reaches the same helper from a background task, so it
    must likewise adopt (fresh L1 mirror, no recompute) and must never
    release a claim it did not take.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_async_deny_adopt",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:21")
    key = generate_cache_key(load.cache_key_prefix, "user:21")
    warm_release = list(backend.release_attempts)
    assert len(warm_release) == 1

    sibling = {"v": 99, "key": "user:21"}
    backend.store[key] = sibling  # published while this worker queued
    backend.deny_async = True
    _force_stale(key, first)

    assert await load("user:21") == first  # stale served, refresh scheduled
    await _drain_background_tasks()

    assert calls == ["user:21"], "refused refresh recomputed a published value"
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {}
    assert _mem_cache[key][1] == sibling
    fresh_until, stale_until = decorators._swr_meta[key]
    assert fresh_until > time.time(), "adopted mirror kept its stale deadline"
    assert stale_until - fresh_until <= _SWR_MAX_STALE_SECONDS + 1
    assert backend.set_calls == [(key, 60)], "adoption re-wrote the shared tier"

    assert await load("user:21") == sibling
    assert calls == ["user:21"]
    assert pending_background_tasks() == 0


@pytest.mark.asyncio
async def test_async_swr_refresh_falsy_claim_without_publication_computes(
    monkeypatch,
):
    """A refused claim with nothing published refreshes by local compute."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_async_deny_compute",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:22")
    key = generate_cache_key(load.cache_key_prefix, "user:22")
    warm_release = list(backend.release_attempts)

    backend.store.pop(key, None)  # nobody published while this worker queued
    backend.deny_async = True
    _force_stale(key, first)

    assert await load("user:22") == first
    await _drain_background_tasks()

    assert calls == ["user:22", "user:22"]
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.store[key] == {"v": 2, "key": "user:22"}
    fresh_until, _ = decorators._swr_meta[key]
    assert fresh_until > time.time()

    assert await load("user:22") == {"v": 2, "key": "user:22"}
    assert calls == ["user:22", "user:22"]


def test_sync_swr_refresh_falsy_claim_adopts_without_compute_or_release(monkeypatch):
    """Sync twin: a refused refresh claim adopts, never releases untaken."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_deny_adopt",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:23")
    key = generate_cache_key(load.cache_key_prefix, "user:23")
    warm_release = list(backend.release_attempts)
    assert len(warm_release) == 1

    sibling = {"v": 99, "key": "user:23"}
    backend.store[key] = sibling
    backend.deny_sync = True
    _force_stale(key, first)

    assert load("user:23") == first  # stale served, refresh scheduled
    _wait_for_sync_refresh()

    assert calls == ["user:23"], "refused sync refresh recomputed a published value"
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {}
    assert _mem_cache[key][1] == sibling
    fresh_until, stale_until = decorators._swr_meta[key]
    assert fresh_until > time.time(), "adopted mirror kept its stale deadline"
    assert stale_until - fresh_until <= _SWR_MAX_STALE_SECONDS + 1

    assert load("user:23") == sibling
    assert calls == ["user:23"]


# ---------------------------------------------------------------------------
# claim release fencing
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_superseded_holder_release_does_not_free_sibling_claim(monkeypatch):
    """A stale holder's release presents its own (expired) token only.

    The claim TTL lapses mid-compute and a sibling re-acquires the same
    claim key. When the stale holder finishes, its release must carry
    the token it acquired -- and the token guard must leave the
    sibling's live claim in place.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    key_holder = {}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_superseded",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        if len(calls) == 2:
            # TTL lapsed; a sibling now holds the claim under its token.
            claim_key = decorators._cross_worker_claim_key(key_holder["key"])
            backend.holders[claim_key] = "tok-sibling"
        return {"v": len(calls), "key": key}

    first = await load("user:24")
    key = generate_cache_key(load.cache_key_prefix, "user:24")
    key_holder["key"] = key
    claim_key = decorators._cross_worker_claim_key(key)
    refresh_token = None  # filled from issued_tokens below, after the warm

    backend.store.pop(key, None)
    _force_stale(key, first)
    assert await load("user:24") == first
    await _drain_background_tasks()
    refresh_token = backend.issued_tokens[-1]

    assert calls == ["user:24", "user:24"]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert refresh_token != "tok-sibling"
    assert backend.holders == {claim_key: "tok-sibling"}, (
        "stale holder freed the sibling's re-acquired claim"
    )
    # The refresh itself still landed locally.
    assert _mem_cache[key][1] == {"v": 2, "key": "user:24"}


@pytest.mark.asyncio
async def test_async_release_failure_does_not_break_cached_result(monkeypatch):
    """A raising release is swallowed; the computed value stands."""
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(ttl=60, prefix="cwfence_async_rel_fail", cross_worker_flight=True)
    async def load(key):
        calls.append(key)
        return {"v": 1, "key": key}

    assert await load("user:25") == {"v": 1, "key": "user:25"}
    key = generate_cache_key(load.cache_key_prefix, "user:25")
    assert calls == ["user:25"]
    assert len(backend.release_attempts) == 1  # attempted, and swallowed
    assert backend.store[key] == {"v": 1, "key": "user:25"}

    assert await load("user:25") == {"v": 1, "key": "user:25"}
    assert calls == ["user:25"]


def test_sync_release_failure_does_not_break_cached_result(monkeypatch):
    """Sync twin: a raising release must not break the request."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(ttl=60, prefix="cwfence_sync_rel_fail", cross_worker_flight=True)
    def load(key):
        calls.append(key)
        return {"v": 1, "key": key}

    assert load("user:26") == {"v": 1, "key": "user:26"}
    key = generate_cache_key(load.cache_key_prefix, "user:26")
    assert calls == ["user:26"]
    assert len(backend.release_attempts) == 1
    assert backend.store[key] == {"v": 1, "key": "user:26"}

    assert load("user:26") == {"v": 1, "key": "user:26"}
    assert calls == ["user:26"]


# ---------------------------------------------------------------------------
# generation fencing of a computing SWR refresh; refresh-error retry
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_invalidation_discards_computing_swr_refresh_but_releases_claim(
    monkeypatch,
):
    """Generation fencing applies to computed refreshes, not only adoption.

    A mutation lands while the refresh is blocked inside the loader:
    the computed value must be discarded (no L1/shared resurrection),
    yet the claim must still be released with its own token.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_compute_race",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        if len(calls) > 1:
            started.set()
            await gate.wait()
        return {"v": len(calls), "key": key}

    first = await load("user:27")
    key = generate_cache_key(load.cache_key_prefix, "user:27")
    claim_key = decorators._cross_worker_claim_key(key)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert await load("user:27") == first  # stale served, refresh blocked
    await wait_until_async(lambda: started.is_set(), message="refresh never started")
    refresh_token = backend.issued_tokens[-1]

    assert operations.cache_delete(key) is True  # mutation mid-refresh
    gate.set()
    await _drain_background_tasks()

    assert calls == ["user:27", "user:27"]
    assert key not in _mem_cache, "fenced refresh resurrected an L1 copy"
    assert key not in backend.store, "fenced refresh rewrote the shared tier"
    assert key not in decorators._swr_meta
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "claim leaked on the fenced exit path"

    assert await load("user:27") == {"v": 3, "key": "user:27"}
    assert calls == ["user:27", "user:27", "user:27"]


@pytest.mark.asyncio
async def test_failed_swr_refresh_releases_claim_and_stale_survives_for_retry(
    monkeypatch,
):
    """A refresh compute error frees the claim and keeps the stale copy."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_swr_error",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        if len(calls) == 2:
            raise RuntimeError("refresh compute failed")
        return {"v": len(calls), "key": key}

    first = await load("user:28")
    key = generate_cache_key(load.cache_key_prefix, "user:28")
    claim_key = decorators._cross_worker_claim_key(key)
    backend.store.pop(key, None)  # refresh must compute, not adopt the warm copy
    _force_stale(key, first)

    assert await load("user:28") == first  # stale served
    await _drain_background_tasks()

    assert calls == ["user:28", "user:28"]
    assert backend.release_attempts[-1] == (claim_key, backend.issued_tokens[-1])
    assert backend.holders == {}, "claim leaked after refresh error"
    assert _mem_cache[key][1] == first  # stale copy survives for the retry
    assert key not in backend.store  # failure is never published

    # Still in its stale window: the next read serves stale and retries.
    assert await load("user:28") == first
    await _drain_background_tasks()
    assert calls == ["user:28", "user:28", "user:28"]
    assert _mem_cache[key][1] == {"v": 3, "key": "user:28"}
    assert await load("user:28") == {"v": 3, "key": "user:28"}
    assert calls == ["user:28", "user:28", "user:28"]
