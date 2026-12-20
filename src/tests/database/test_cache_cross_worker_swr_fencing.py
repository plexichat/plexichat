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
successful retry. The sync twins of every async scenario live here too,
plus the falsy-adoption racing an invalidation, a sibling publishing
while the refresh queued for its (empty-token) claim, and a raising
release on the SWR path itself. A final section races queued-publication
adoption (granted and empty-token claims) against an invalidation landing
either during the adoption read or during the queued wait itself, plus the
remaining interleavings: an empty-token queued invalidation fencing the
fallback compute, a fenced adoption whose release raises, a post-
invalidation republication surviving a fenced adoption, and invalidation
via the pattern API while queued. A last section adds the interleavings
still open after that: a cold-miss granted queued adoption fenced
mid-read (the caller still receives the adopted value, but nothing is
cached), a claim acquire that *raises* after a queued invalidation
(fallback compute fenced, no release attempted), a wildcard pattern
invalidation while queued, and a post-invalidation republication
landing during the fenced fallback compute (which must not clobber it).
A further section extends the same matrix to the cold (non-SWR) path:
granted and empty-token queued invalidation fencing the foreground
fallback compute, a republication landing during the adoption read
itself, and the empty-token SWR fallback compute racing a republication
that lands while it runs. The closing section adds the still-open cold
foreground twins: granted and empty-token fallback computes racing a
republication that lands while the foreground compute itself runs, and
the empty-token cold adoption raced by a mid-read invalidation plus
republication. The final section adds the last cold interleavings: a
mid-compute invalidation (rather than a queued one) fencing the granted
and empty-token foreground computes while a post-mutation republication
lands during the same compute, and a raising claim acquire on the cold
path whose gated fallback compute races that republication. One further
section adds the last cold cells: the granted and empty-token computes
fenced by a mid-compute invalidation that no republication follows
(the next call recomputes and caches afresh), and a cleanly raising
acquire (no queued publication/invalidation) whose gated foreground
compute is fenced by a mid-compute invalidation plus republication.
One further section completes the clean cold matrix after those twins:
the cleanly raising acquire fenced by a mid-compute invalidation that
no republication follows (the next call recomputes and caches afresh),
the granted fenced compute whose release backend raises (the caller
still receives its value, the claim stays held until the next call
re-acquires and releases cleanly), and the granted fenced compute that
itself raises mid-invalidation (the error propagates unmasked, the
claim is still released in ``finally``, and the retry caches).
One further section completes the compute-error row of that clean cold
matrix: the granted compute raising after a mid-compute invalidation
plus republication (the republished copy is preserved and adopted by
the next call), the empty-token and cleanly raising-acquire computes
raising after a mid-compute invalidation alone (no release attempted,
retry recomputes and caches), and the granted compute raising while
its ``finally`` release backend also raises (the compute error still
propagates unmasked and the claim stays held).
One further section completes the republication side of that
compute-error row: the empty-token and cleanly raising-acquire
computes raising after a mid-compute invalidation plus republication
(no release attempted, the republished copy is preserved and adopted
by the next call), and the granted compute raising after that same
republication while its ``finally`` release backend also raises (the
compute error still propagates unmasked, the claim stays held, and
the next call adopts the republication without acquiring or
releasing).
One further section moves the mid-compute invalidation itself onto
the pattern API for the cold path (the pattern cells above race the
queued wait, not a running foreground compute): an exact-key pattern
fencing a granted cold compute that returns, a wildcard pattern
fencing an empty-token cold compute that returns (with a release
backend that would raise if an untaken claim were ever released), and
a wildcard pattern fencing a cleanly raising-acquire cold compute
that itself raises (again with no release attempted). In every case
the caller still receives its computed value (or its unmasked compute
error) while the fenced store leaves both tiers untouched, and the
next call recomputes and caches afresh.
One further section swaps the compute outcome for each acquire
outcome on that same pattern-API cold path: a wildcard pattern
fencing a granted cold compute that raises (its granted claim is
still released from ``finally``), an exact-key pattern fencing an
empty-token cold compute that raises, and an exact-key pattern
fencing a cleanly raising-acquire cold compute that returns (the
latter two with no release attempted for the untaken claim). In
every case the caller still receives its computed value (or its
unmasked compute error) while the fenced store leaves both tiers
untouched, and the next call recomputes and caches afresh.
One further section completes the granted raising-release quadrant
and the no-invalidation compute-error baselines: a granted compute
that returns after a mid-compute invalidation plus republication
while its ``finally`` release backend raises (the caller still
receives its value, the fenced store preserves the republished copy,
and the next call adopts it without acquiring or releasing), a
granted compute raising with no mid-compute invalidation at all
while its release backend also raises (the compute error still
propagates unmasked and the claim stays held), and the empty-token
and cleanly raising-acquire computes raising with no mid-compute
invalidation (no release attempted for the untaken claim, and the
next call recomputes and caches afresh).
One further section moves the republication itself onto the pattern
API for the cold path: a pattern invalidation landing mid-compute
followed by a sibling republication, racing granted, empty-token and
cleanly raising-acquire computes that raise (the granted claim's
release backend itself raising, the untaken claims with no release
attempted) and a granted compute that returns while its release
backend raises. In every case the caller still receives its computed
value (or its unmasked compute error) while the fenced store
preserves the republished copy, and the next call adopts that
republication without recomputing. One further section completes the
exact/wildcard flavor cross for that pattern + republication row with
the swapped-flavor twins of its four landed cells.
"""

import asyncio
import fnmatch
import threading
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
        self.on_get = None  # one-shot hook run inside a shared read
        self._seq = 0

    # value tier ------------------------------------------------------------
    def get(self, key):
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
        for k in keys:
            self.store.pop(k, None)
        return len(keys)

    def keys(self, pattern):
        return [k for k in self.store if fnmatch.fnmatchcase(k, pattern)]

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

    @decorators.cached(
        ttl=60, prefix="cwfence_async_rel_fail", cross_worker_flight=True
    )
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


# ---------------------------------------------------------------------------
# sync twins of the scenarios above (the sync state machine is separate code)
# ---------------------------------------------------------------------------


def test_sync_swr_refresh_falsy_claim_without_publication_computes(monkeypatch):
    """Sync twin of the async refused-claim/no-publication refresh."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_deny_compute",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:29")
    key = generate_cache_key(load.cache_key_prefix, "user:29")
    warm_release = list(backend.release_attempts)

    backend.store.pop(key, None)  # nobody published while this worker queued
    backend.deny_sync = True
    _force_stale(key, first)

    assert load("user:29") == first
    _wait_for_sync_refresh()

    assert calls == ["user:29", "user:29"]
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {}
    assert backend.store[key] == {"v": 2, "key": "user:29"}
    fresh_until, _ = decorators._swr_meta[key]
    assert fresh_until > time.time()

    assert load("user:29") == {"v": 2, "key": "user:29"}
    assert calls == ["user:29", "user:29"]


def test_sync_superseded_holder_release_does_not_free_sibling_claim(monkeypatch):
    """Sync twin: a stale holder's release must not free a re-acquired claim."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    key_holder = {}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_superseded",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        if len(calls) == 2:
            # TTL lapsed; a sibling now holds the claim under its token.
            claim_key = decorators._cross_worker_claim_key(key_holder["key"])
            backend.holders[claim_key] = "tok-sibling"
        return {"v": len(calls), "key": key}

    first = load("user:30")
    key = generate_cache_key(load.cache_key_prefix, "user:30")
    key_holder["key"] = key
    claim_key = decorators._cross_worker_claim_key(key)

    backend.store.pop(key, None)
    _force_stale(key, first)
    assert load("user:30") == first
    _wait_for_sync_refresh()
    refresh_token = backend.issued_tokens[-1]

    assert calls == ["user:30", "user:30"]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert refresh_token != "tok-sibling"
    assert backend.holders == {claim_key: "tok-sibling"}, (
        "stale holder freed the sibling's re-acquired claim"
    )
    assert _mem_cache[key][1] == {"v": 2, "key": "user:30"}


def test_sync_invalidation_discards_computing_swr_refresh_but_releases_claim(
    monkeypatch,
):
    """Sync twin: generation fencing discards a computing refresh, frees claim."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_compute_race",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        if len(calls) > 1:
            started.set()
            gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    first = load("user:31")
    key = generate_cache_key(load.cache_key_prefix, "user:31")
    claim_key = decorators._cross_worker_claim_key(key)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert load("user:31") == first  # stale served, refresh blocked
    assert started.wait(timeout=3)
    refresh_token = backend.issued_tokens[-1]

    assert operations.cache_delete(key) is True  # mutation mid-refresh
    gate.set()
    # The invalidation already dropped the flight entry, so poll for the
    # release itself: it runs in the finally after the fenced store attempt.
    wait_until(
        lambda: (claim_key, refresh_token) in backend.release_attempts,
        timeout=3,
        message="fenced sync refresh never released its claim",
    )
    _wait_for_sync_refresh()

    assert calls == ["user:31", "user:31"]
    assert key not in _mem_cache, "fenced refresh resurrected an L1 copy"
    assert key not in backend.store, "fenced refresh rewrote the shared tier"
    assert key not in decorators._swr_meta
    assert backend.holders == {}, "claim leaked on the fenced exit path"

    assert load("user:31") == {"v": 3, "key": "user:31"}
    assert calls == ["user:31", "user:31", "user:31"]


def test_sync_failed_swr_refresh_releases_claim_and_stale_survives_for_retry(
    monkeypatch,
):
    """Sync twin: a refresh compute error frees the claim, stale survives."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_swr_error",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        if len(calls) == 2:
            raise RuntimeError("refresh compute failed")
        return {"v": len(calls), "key": key}

    first = load("user:32")
    key = generate_cache_key(load.cache_key_prefix, "user:32")
    claim_key = decorators._cross_worker_claim_key(key)
    backend.store.pop(key, None)  # refresh must compute, not adopt the warm copy
    _force_stale(key, first)

    assert load("user:32") == first  # stale served
    _wait_for_sync_refresh()

    assert calls == ["user:32", "user:32"]
    assert backend.release_attempts[-1] == (claim_key, backend.issued_tokens[-1])
    assert backend.holders == {}, "claim leaked after refresh error"
    assert _mem_cache[key][1] == first  # stale copy survives for the retry
    assert key not in backend.store  # failure is never published

    # Still in its stale window: the next read serves stale and retries.
    assert load("user:32") == first
    _wait_for_sync_refresh()
    assert calls == ["user:32", "user:32", "user:32"]
    assert _mem_cache[key][1] == {"v": 3, "key": "user:32"}
    assert load("user:32") == {"v": 3, "key": "user:32"}
    assert calls == ["user:32", "user:32", "user:32"]


# ---------------------------------------------------------------------------
# SWR-path release failure; adoption racing invalidation; queued publication
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_swr_refresh_release_failure_keeps_refreshed_value(
    monkeypatch,
):
    """A raising release on the refresh path must not lose the refresh.

    The cold-path release-failure tests cover the request itself; on the
    SWR path the release runs in a background task, so a raise there must
    neither surface to the stale reader nor discard the computed value.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_swr_rel_fail",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:33")
    key = generate_cache_key(load.cache_key_prefix, "user:33")
    claim_key = decorators._cross_worker_claim_key(key)
    backend.store.pop(key, None)  # refresh must compute, not adopt the warm copy
    backend.fail_release_async = True
    _force_stale(key, first)

    assert await load("user:33") == first
    await _drain_background_tasks()

    assert calls == ["user:33", "user:33"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    # The fake's holder entry survives because the release raised before
    # freeing it (the real claim expires by TTL); the value must stand.
    assert backend.holders == {claim_key: refresh_token}
    assert backend.store[key] == {"v": 2, "key": "user:33"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:33"}
    fresh_until, _ = decorators._swr_meta[key]
    assert fresh_until > time.time()

    assert await load("user:33") == {"v": 2, "key": "user:33"}
    assert calls == ["user:33", "user:33"]
    assert pending_background_tasks() == 0


def test_sync_swr_refresh_release_failure_keeps_refreshed_value(monkeypatch):
    """Sync twin: a raising release in the refresh thread loses nothing."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_swr_rel_fail",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:34")
    key = generate_cache_key(load.cache_key_prefix, "user:34")
    claim_key = decorators._cross_worker_claim_key(key)
    backend.store.pop(key, None)  # refresh must compute, not adopt the warm copy
    backend.fail_release_sync = True
    _force_stale(key, first)

    assert load("user:34") == first
    _wait_for_sync_refresh()

    assert calls == ["user:34", "user:34"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {claim_key: refresh_token}
    assert backend.store[key] == {"v": 2, "key": "user:34"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:34"}
    fresh_until, _ = decorators._swr_meta[key]
    assert fresh_until > time.time()

    assert load("user:34") == {"v": 2, "key": "user:34"}
    assert calls == ["user:34", "user:34"]


@pytest.mark.asyncio
async def test_async_swr_falsy_adoption_racing_invalidation_is_fenced(
    monkeypatch,
):
    """Generation fencing also applies to refused-claim SWR adoption.

    The holder-path adoption race is covered in the flight module; here
    the refresh never held a claim, so the fenced adoption must leave no
    L1/shared resurrection and must never release a claim it did not take.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_adopt_race",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:35")
    key = generate_cache_key(load.cache_key_prefix, "user:35")
    warm_release = list(backend.release_attempts)

    backend.store[key] = {"v": 99, "key": "user:35"}
    backend.deny_async = True
    _force_stale(key, first)

    def invalidate_during_adoption_read():
        # Runs between the shared read and the L1 mirror write.
        invalidated.append(operations.cache_delete(key))

    backend.on_get = invalidate_during_adoption_read

    assert await load("user:35") == first  # stale served, adoption scheduled
    await _drain_background_tasks()

    assert invalidated == [True]
    assert calls == ["user:35"], "fenced adoption recomputed"
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {}
    assert key not in _mem_cache, "fenced adoption resurrected an L1 copy"
    assert key not in decorators._swr_meta
    assert key not in backend.store

    # Nothing was resurrected: the next read computes locally (claim still
    # refused, nothing published) instead of serving the fenced adoption.
    assert await load("user:35") == {"v": 2, "key": "user:35"}
    assert calls == ["user:35", "user:35"]


@pytest.mark.asyncio
async def test_async_swr_empty_token_adopts_value_published_while_queued(
    monkeypatch,
):
    """An empty-string token is refused; a queued-time publication is adopted.

    The sibling publishes *during* the refused acquire (while this worker
    was queued on the claim), not before the refresh was scheduled.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_empty_token",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:36")
    key = generate_cache_key(load.cache_key_prefix, "user:36")
    claim_key = decorators._cross_worker_claim_key(key)
    warm_release = list(backend.release_attempts)
    sibling = {"v": 99, "key": "user:36"}

    async def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        # The live holder published while this worker queued, then its
        # claim lapsed into an empty token by the time we were answered.
        backend.store[key] = sibling
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert await load("user:36") == first
    await _drain_background_tasks()

    assert calls == ["user:36"], "empty-token refresh recomputed a publication"
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == sibling
    fresh_until, _ = decorators._swr_meta[key]
    assert fresh_until > time.time()

    assert await load("user:36") == sibling
    assert calls == ["user:36"]


# ---------------------------------------------------------------------------
# granted-claim queued publication; release failure on error/adoption paths
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_swr_granted_claim_adopts_value_published_while_queued(
    monkeypatch,
):
    """A granted token still adopts a publication landed while queued.

    Unlike the falsy/empty-token cases above, this refresh *holds* a
    claim: after acquiring it must notice the sibling value published
    during the wait, adopt it without computing, and release its own
    token (never the sibling's).
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_granted_queued",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:37")
    key = generate_cache_key(load.cache_key_prefix, "user:37")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:37"}

    async def queued_grant_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        # Sibling published (and released) while we queued; now we win.
        backend.store[key] = sibling
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", queued_grant_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert await load("user:37") == first
    await _drain_background_tasks()

    assert calls == ["user:37"], "granted refresh recomputed a queued publication"
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "granted adoption leaked its claim"
    assert _mem_cache[key][1] == sibling
    assert backend.set_calls == [(key, 60)], "adoption re-wrote the shared tier"
    fresh_until, _ = decorators._swr_meta[key]
    assert fresh_until > time.time()

    assert await load("user:37") == sibling
    assert calls == ["user:37"]
    assert pending_background_tasks() == 0


def test_sync_swr_granted_claim_adopts_value_published_while_queued(monkeypatch):
    """Sync twin: granted token adopts a queued-time publication, frees claim."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_granted_queued",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:38")
    key = generate_cache_key(load.cache_key_prefix, "user:38")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:38"}

    def queued_grant_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        backend.store[key] = sibling
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", queued_grant_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert load("user:38") == first
    _wait_for_sync_refresh()

    assert calls == ["user:38"], "granted sync refresh recomputed a queued publication"
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "granted sync adoption leaked its claim"
    assert _mem_cache[key][1] == sibling
    fresh_until, _ = decorators._swr_meta[key]
    assert fresh_until > time.time()

    assert load("user:38") == sibling
    assert calls == ["user:38"]


@pytest.mark.asyncio
async def test_async_swr_release_failure_on_compute_error_keeps_stale_and_retry(
    monkeypatch,
):
    """Release failure in ``finally`` must not mask a refresh compute error.

    The refresh raises and its release raises too: neither may surface
    to the stale reader, the stale copy must survive, and once the
    release backend recovers the next stale read retries successfully.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_swr_err_rel_fail",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        if len(calls) == 2:
            raise RuntimeError("refresh compute failed")
        return {"v": len(calls), "key": key}

    first = await load("user:39")
    key = generate_cache_key(load.cache_key_prefix, "user:39")
    claim_key = decorators._cross_worker_claim_key(key)
    backend.store.pop(key, None)
    backend.fail_release_async = True
    _force_stale(key, first)

    assert await load("user:39") == first
    await _drain_background_tasks()

    assert calls == ["user:39", "user:39"]
    failed_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, failed_token)
    # Release raised before freeing (real claim expires by TTL).
    assert backend.holders == {claim_key: failed_token}
    assert _mem_cache[key][1] == first, "stale copy lost after error+release failure"
    assert key not in backend.store
    assert pending_background_tasks() == 0

    backend.fail_release_async = False
    assert await load("user:39") == first  # stale served, retry scheduled
    await _drain_background_tasks()
    assert calls == ["user:39", "user:39", "user:39"]
    assert backend.holders == {}, "successful retry leaked its claim"
    assert _mem_cache[key][1] == {"v": 3, "key": "user:39"}
    assert await load("user:39") == {"v": 3, "key": "user:39"}
    assert calls == ["user:39", "user:39", "user:39"]


def test_sync_swr_release_failure_on_compute_error_keeps_stale_and_retry(monkeypatch):
    """Sync twin: error+release failure keeps stale; recovery retries."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_swr_err_rel_fail",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        if len(calls) == 2:
            raise RuntimeError("refresh compute failed")
        return {"v": len(calls), "key": key}

    first = load("user:40")
    key = generate_cache_key(load.cache_key_prefix, "user:40")
    claim_key = decorators._cross_worker_claim_key(key)
    backend.store.pop(key, None)
    backend.fail_release_sync = True
    _force_stale(key, first)

    assert load("user:40") == first
    _wait_for_sync_refresh()

    assert calls == ["user:40", "user:40"]
    failed_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, failed_token)
    assert backend.holders == {claim_key: failed_token}
    assert _mem_cache[key][1] == first, "stale copy lost after error+release failure"
    assert key not in backend.store

    backend.fail_release_sync = False
    assert load("user:40") == first
    _wait_for_sync_refresh()
    assert calls == ["user:40", "user:40", "user:40"]
    assert backend.holders == {}, "successful retry leaked its claim"
    assert _mem_cache[key][1] == {"v": 3, "key": "user:40"}
    assert load("user:40") == {"v": 3, "key": "user:40"}
    assert calls == ["user:40", "user:40", "user:40"]


@pytest.mark.asyncio
async def test_async_swr_release_failure_on_granted_adoption_keeps_adopted(
    monkeypatch,
):
    """A raising release on the granted-adoption exit keeps the adoption.

    The refresh holds a token, adopts the queued-time publication and
    returns through ``finally``; a release raise there must neither
    discard the adopted fresh mirror nor surface to any reader.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_adopt_rel_fail",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:41")
    key = generate_cache_key(load.cache_key_prefix, "user:41")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:41"}

    async def queued_grant_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        backend.store[key] = sibling
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", queued_grant_acquire)
    backend.store.pop(key, None)
    backend.fail_release_async = True
    _force_stale(key, first)

    assert await load("user:41") == first
    await _drain_background_tasks()

    assert calls == ["user:41"], "adoption+release-failure recomputed"
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {claim_key: refresh_token}
    assert _mem_cache[key][1] == sibling
    fresh_until, _ = decorators._swr_meta[key]
    assert fresh_until > time.time()
    assert pending_background_tasks() == 0

    release_attempts = list(backend.release_attempts)
    assert await load("user:41") == sibling
    assert calls == ["user:41"]
    assert backend.release_attempts == release_attempts, "fresh hit released a claim"


def test_sync_swr_empty_token_adopts_value_published_while_queued(monkeypatch):
    """Sync twin of the async empty-token queued publication."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_empty_token",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:42")
    key = generate_cache_key(load.cache_key_prefix, "user:42")
    claim_key = decorators._cross_worker_claim_key(key)
    warm_release = list(backend.release_attempts)
    sibling = {"v": 99, "key": "user:42"}

    def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.store[key] = sibling
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert load("user:42") == first
    _wait_for_sync_refresh()

    assert calls == ["user:42"], "sync empty-token refresh recomputed a publication"
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == sibling
    fresh_until, _ = decorators._swr_meta[key]
    assert fresh_until > time.time()

    assert load("user:42") == sibling
    assert calls == ["user:42"]


# ---------------------------------------------------------------------------
# queued-publication adoption racing invalidation
# ---------------------------------------------------------------------------
# The tests above publish while queued and then adopt cleanly. The three
# races below interleave a mutation (``cache_delete``, which bumps the
# generation) with that adoption:
#   * granted claim, invalidation lands *during* the adoption read
#     (between the shared read returning the sibling value and the L1
#     mirror being installed);
#   * empty-token claim, same during-read invalidation;
#   * granted claim, invalidation lands *while queued* -- inside the
#     acquire, after the sibling published but before the adoption read --
#     so the adoption must miss and the fallback compute must be fenced
#     too, while the claim is still released with its own token.


@pytest.mark.asyncio
async def test_async_granted_queued_adoption_racing_invalidation_is_fenced(
    monkeypatch,
):
    """Granted queued adoption fenced by a mid-read invalidation.

    The refresh won its token after the sibling published, but a mutation
    deletes the key while the adoption read is returning the sibling
    value. The adoption must not resurrect L1/shared state, must not
    recompute, and must still release its own token in ``finally``.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_granted_adopt_race",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:43")
    key = generate_cache_key(load.cache_key_prefix, "user:43")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:43"}

    async def queued_grant_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", queued_grant_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    def invalidate_during_adoption_read():
        invalidated.append(operations.cache_delete(key))

    backend.on_get = invalidate_during_adoption_read

    assert await load("user:43") == first
    await _drain_background_tasks()

    assert invalidated == [True]
    assert calls == ["user:43"], "fenced granted adoption recomputed"
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "fenced granted adoption leaked its claim"
    assert key not in _mem_cache, "fenced granted adoption resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced granted adoption resurrected shared"
    assert backend.set_calls == [(key, 60)], "adoption re-wrote the shared tier"

    phase["queued"] = False
    assert await load("user:43") == {"v": 2, "key": "user:43"}
    assert calls == ["user:43", "user:43"]
    assert backend.store[key] == {"v": 2, "key": "user:43"}


def test_sync_granted_queued_adoption_racing_invalidation_is_fenced(monkeypatch):
    """Sync twin: granted queued adoption fenced by a mid-read invalidation."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_granted_adopt_race",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:44")
    key = generate_cache_key(load.cache_key_prefix, "user:44")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:44"}

    def queued_grant_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", queued_grant_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    def invalidate_during_adoption_read():
        invalidated.append(operations.cache_delete(key))

    backend.on_get = invalidate_during_adoption_read

    assert load("user:44") == first
    _wait_for_sync_refresh()

    assert invalidated == [True]
    assert calls == ["user:44"], "fenced granted sync adoption recomputed"
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "fenced granted sync adoption leaked its claim"
    assert key not in _mem_cache, "fenced granted sync adoption resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store

    phase["queued"] = False
    assert load("user:44") == {"v": 2, "key": "user:44"}
    assert calls == ["user:44", "user:44"]
    assert backend.store[key] == {"v": 2, "key": "user:44"}


@pytest.mark.asyncio
async def test_async_empty_token_queued_adoption_racing_invalidation_is_fenced(
    monkeypatch,
):
    """Empty-token queued adoption fenced by a mid-read invalidation.

    The sibling published while this worker queued and the claim came
    back empty; a mutation then deletes the key mid-adoption-read. No
    resurrection, no recompute, and no release of a claim never taken
    (the sibling's holder entry stays untouched).
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_empty_adopt_race",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:45")
    key = generate_cache_key(load.cache_key_prefix, "user:45")
    claim_key = decorators._cross_worker_claim_key(key)
    warm_release = list(backend.release_attempts)
    sibling = {"v": 99, "key": "user:45"}

    async def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            backend.store[key] = sibling
            backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    def invalidate_during_adoption_read():
        invalidated.append(operations.cache_delete(key))

    backend.on_get = invalidate_during_adoption_read

    assert await load("user:45") == first
    await _drain_background_tasks()

    assert invalidated == [True]
    assert calls == ["user:45"], "fenced empty-token adoption recomputed"
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced empty-token adoption resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store

    phase["queued"] = False
    assert await load("user:45") == {"v": 2, "key": "user:45"}
    assert calls == ["user:45", "user:45"]


def test_sync_empty_token_queued_adoption_racing_invalidation_is_fenced(monkeypatch):
    """Sync twin: empty-token queued adoption fenced by mid-read invalidation."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_empty_adopt_race",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:46")
    key = generate_cache_key(load.cache_key_prefix, "user:46")
    claim_key = decorators._cross_worker_claim_key(key)
    warm_release = list(backend.release_attempts)
    sibling = {"v": 99, "key": "user:46"}

    def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            backend.store[key] = sibling
            backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    def invalidate_during_adoption_read():
        invalidated.append(operations.cache_delete(key))

    backend.on_get = invalidate_during_adoption_read

    assert load("user:46") == first
    _wait_for_sync_refresh()

    assert invalidated == [True]
    assert calls == ["user:46"], "fenced sync empty-token adoption recomputed"
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced sync empty-token adoption resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store

    phase["queued"] = False
    assert load("user:46") == {"v": 2, "key": "user:46"}
    assert calls == ["user:46", "user:46"]


@pytest.mark.asyncio
async def test_async_invalidation_while_queued_fences_adoption_and_fallback_compute(
    monkeypatch,
):
    """Invalidation during the queued wait fences adoption *and* compute.

    The sibling publishes while this worker queues, then a mutation
    deletes the key before the worker is granted its token. The
    adoption read now misses, so the refresh falls back to computing --
    but that compute started under the pre-invalidation generation, so
    its store must be fenced too. The granted claim is still released.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_granted_queued_inval",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:47")
    key = generate_cache_key(load.cache_key_prefix, "user:47")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:47"}

    async def queued_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            # Sibling published while we queued; a mutation then landed
            # before the claim was granted to us.
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", queued_invalidate_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert await load("user:47") == first
    await _drain_background_tasks()

    assert invalidated == [True]
    # Adoption missed (the publication was deleted), so the refresh did
    # compute -- but its store was fenced by the generation bump.
    assert calls == ["user:47", "user:47"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "claim leaked after queued invalidation"
    assert key not in _mem_cache, "fenced fallback compute resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced fallback compute rewrote shared"

    phase["queued"] = False
    assert await load("user:47") == {"v": 3, "key": "user:47"}
    assert calls == ["user:47", "user:47", "user:47"]
    assert backend.store[key] == {"v": 3, "key": "user:47"}


def test_sync_invalidation_while_queued_fences_adoption_and_fallback_compute(
    monkeypatch,
):
    """Sync twin: queued invalidation fences adoption and fallback compute."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_granted_queued_inval",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:48")
    key = generate_cache_key(load.cache_key_prefix, "user:48")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:48"}

    def queued_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", queued_invalidate_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert load("user:48") == first
    _wait_for_sync_refresh()

    assert invalidated == [True]
    assert calls == ["user:48", "user:48"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "claim leaked after queued invalidation"
    assert key not in _mem_cache, "fenced fallback compute resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced fallback compute rewrote shared"

    phase["queued"] = False
    assert load("user:48") == {"v": 3, "key": "user:48"}
    assert calls == ["user:48", "user:48", "user:48"]
    assert backend.store[key] == {"v": 3, "key": "user:48"}


# ---------------------------------------------------------------------------
# queued-publication adoption vs invalidation: remaining interleavings
# ---------------------------------------------------------------------------
# The section above races a granted claim against an invalidation landing
# while queued or mid-adoption-read, and an empty-token claim against a
# mid-read invalidation. Still uncovered:
#   * an empty-token claim whose queued wait is invalidated -- the
#     adoption read misses, so the falsy branch falls back to a local
#     compute that must be fenced too, without releasing an untaken claim;
#   * a granted adoption fenced by a mid-read invalidation whose release
#     then *raises* -- the fenced exit must still present its own token
#     and the raise must neither resurrect the adoption nor surface;
#   * a sibling republishing a *new* value after invalidating the queued
#     publication -- the (conservatively fenced) adoption must leave that
#     post-invalidation shared copy untouched for the next reader;
#   * the invalidation arriving via the pattern API (exact-key pattern)
#     during the queued wait, which bumps the generation through the
#     pattern path rather than ``cache_delete``.


@pytest.mark.asyncio
async def test_async_empty_token_invalidation_while_queued_fences_fallback_compute(
    monkeypatch,
):
    """Empty-token queued wait invalidated: fallback compute is fenced.

    The sibling publishes while this worker queues for its claim, a
    mutation deletes the key, and the claim is then answered with an
    empty token. The adoption read misses (the publication is gone), so
    the refresh computes locally -- but under the pre-invalidation
    generation, so that compute's store must be fenced. No claim was
    taken, so nothing may be released and the sibling holder entry must
    stay untouched.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_empty_queued_inval",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:49")
    key = generate_cache_key(load.cache_key_prefix, "user:49")
    claim_key = decorators._cross_worker_claim_key(key)
    warm_release = list(backend.release_attempts)
    sibling = {"v": 99, "key": "user:49"}

    async def empty_token_queued_invalidate_acquire(
        key_arg, timeout=None, lock_timeout=None
    ):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            # Sibling published while we queued; a mutation then landed
            # before the claim was answered (empty) to us.
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
            backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_queued_invalidate_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert await load("user:49") == first
    await _drain_background_tasks()

    assert invalidated == [True]
    # Adoption missed (the publication was deleted), so the refresh did
    # compute -- but its store was fenced by the generation bump.
    assert calls == ["user:49", "user:49"]
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced fallback compute resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced fallback compute rewrote shared"

    phase["queued"] = False
    assert await load("user:49") == {"v": 3, "key": "user:49"}
    assert calls == ["user:49", "user:49", "user:49"]
    assert backend.store[key] == {"v": 3, "key": "user:49"}


def test_sync_empty_token_invalidation_while_queued_fences_fallback_compute(
    monkeypatch,
):
    """Sync twin: empty-token queued invalidation fences the fallback compute."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_empty_queued_inval",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:50")
    key = generate_cache_key(load.cache_key_prefix, "user:50")
    claim_key = decorators._cross_worker_claim_key(key)
    warm_release = list(backend.release_attempts)
    sibling = {"v": 99, "key": "user:50"}

    def empty_token_queued_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
            backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_queued_invalidate_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert load("user:50") == first
    _wait_for_sync_refresh()

    assert invalidated == [True]
    assert calls == ["user:50", "user:50"]
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced fallback compute resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced fallback compute rewrote shared"

    phase["queued"] = False
    assert load("user:50") == {"v": 3, "key": "user:50"}
    assert calls == ["user:50", "user:50", "user:50"]
    assert backend.store[key] == {"v": 3, "key": "user:50"}


@pytest.mark.asyncio
async def test_async_fenced_granted_adoption_with_raising_release_stays_fenced(
    monkeypatch,
):
    """A fenced granted adoption whose release raises stays fully fenced.

    The mid-read invalidation fences the adoption; the ``finally``
    release then raises. The raise must be swallowed (it surfaces
    nowhere), the adoption must not be resurrected by it, and the claim
    attempt must still carry this worker's own token.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_fenced_adopt_rel_fail",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:51")
    key = generate_cache_key(load.cache_key_prefix, "user:51")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:51"}

    async def queued_grant_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", queued_grant_acquire)
    backend.store.pop(key, None)
    backend.fail_release_async = True
    _force_stale(key, first)

    def invalidate_during_adoption_read():
        invalidated.append(operations.cache_delete(key))

    backend.on_get = invalidate_during_adoption_read

    assert await load("user:51") == first
    await _drain_background_tasks()

    assert invalidated == [True]
    assert calls == ["user:51"], "fenced adoption + raising release recomputed"
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    # The fake's holder survives only because the release raised before
    # freeing it (the real claim expires by TTL).
    assert backend.holders == {claim_key: refresh_token}
    assert key not in _mem_cache, "raising release resurrected the fenced adoption"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "raising release rewrote the shared tier"
    assert backend.set_calls == [(key, 60)], "adoption re-wrote the shared tier"
    assert pending_background_tasks() == 0

    backend.fail_release_async = False
    phase["queued"] = False
    assert await load("user:51") == {"v": 2, "key": "user:51"}
    assert calls == ["user:51", "user:51"]
    assert backend.store[key] == {"v": 2, "key": "user:51"}
    assert backend.holders == {}, "recovery compute leaked its claim"


def test_sync_fenced_granted_adoption_with_raising_release_stays_fenced(monkeypatch):
    """Sync twin: fenced adoption + raising release in the refresh thread."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_fenced_adopt_rel_fail",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:52")
    key = generate_cache_key(load.cache_key_prefix, "user:52")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:52"}

    def queued_grant_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", queued_grant_acquire)
    backend.store.pop(key, None)
    backend.fail_release_sync = True
    _force_stale(key, first)

    def invalidate_during_adoption_read():
        invalidated.append(operations.cache_delete(key))

    backend.on_get = invalidate_during_adoption_read

    assert load("user:52") == first
    _wait_for_sync_refresh()

    assert invalidated == [True]
    assert calls == ["user:52"], "fenced sync adoption + raising release recomputed"
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {claim_key: refresh_token}
    assert key not in _mem_cache, "raising release resurrected the fenced adoption"
    assert key not in decorators._swr_meta
    assert key not in backend.store

    backend.fail_release_sync = False
    phase["queued"] = False
    assert load("user:52") == {"v": 2, "key": "user:52"}
    assert calls == ["user:52", "user:52"]
    assert backend.store[key] == {"v": 2, "key": "user:52"}
    assert backend.holders == {}, "recovery compute leaked its claim"


@pytest.mark.asyncio
async def test_async_republish_after_queued_invalidation_survives_fenced_adoption(
    monkeypatch,
):
    """A post-invalidation republication survives a fenced queued adoption.

    While this worker queued, the sibling published, a mutation deleted
    that publication, and the sibling then republished a *new* value
    from the post-mutation state. This worker is granted its token and
    its adoption read returns the new value, but the generation captured
    at refresh start no longer matches, so the adoption is fenced: no
    L1 install, no recompute -- and, critically, no clobbering of the
    new shared copy, which the next reader adopts cleanly.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_republish_queued",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:53")
    key = generate_cache_key(load.cache_key_prefix, "user:53")
    claim_key = decorators._cross_worker_claim_key(key)
    stale_sibling = {"v": 99, "key": "user:53"}
    republished = {"v": 100, "key": "user:53"}

    async def queued_republish_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = stale_sibling
            invalidated.append(operations.cache_delete(key))
            backend.store[key] = republished
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", queued_republish_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert await load("user:53") == first
    await _drain_background_tasks()

    assert invalidated == [True]
    assert calls == ["user:53"], "fenced republication adoption recomputed"
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "fenced republication adoption leaked its claim"
    assert key not in _mem_cache, "fenced adoption installed the republication in L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced adoption clobbered the shared copy"
    )
    assert backend.set_calls == [(key, 60)], "adoption re-wrote the shared tier"

    # The next reader (fresh generation) adopts the republication from
    # the shared tier without computing.
    assert await load("user:53") == republished
    assert calls == ["user:53"]
    assert _mem_cache[key][1] == republished
    assert backend.set_calls == [(key, 60)]


def test_sync_republish_after_queued_invalidation_survives_fenced_adoption(monkeypatch):
    """Sync twin: a post-invalidation republication survives fenced adoption."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_republish_queued",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:54")
    key = generate_cache_key(load.cache_key_prefix, "user:54")
    claim_key = decorators._cross_worker_claim_key(key)
    stale_sibling = {"v": 99, "key": "user:54"}
    republished = {"v": 100, "key": "user:54"}

    def queued_republish_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = stale_sibling
            invalidated.append(operations.cache_delete(key))
            backend.store[key] = republished
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", queued_republish_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert load("user:54") == first
    _wait_for_sync_refresh()

    assert invalidated == [True]
    assert calls == ["user:54"], "fenced sync republication adoption recomputed"
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "fenced republication adoption leaked its claim"
    assert key not in _mem_cache, "fenced adoption installed the republication in L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced adoption clobbered the shared copy"
    )

    assert load("user:54") == republished
    assert calls == ["user:54"]
    assert _mem_cache[key][1] == republished


@pytest.mark.asyncio
async def test_async_pattern_invalidation_while_queued_fences_adoption_and_compute(
    monkeypatch,
):
    """Exact-key pattern invalidation while queued fences adoption *and* compute.

    Same interleaving as the ``cache_delete`` queued-invalidation test,
    but the mutation invalidates through ``invalidate_pattern`` (the
    namespace-invalidation API), which bumps the generation via the
    pattern path. The adoption read must still miss and the fallback
    compute must still be fenced, with the granted claim released.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_pattern_queued_inval",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:55")
    key = generate_cache_key(load.cache_key_prefix, "user:55")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:55"}

    async def queued_pattern_invalidate_acquire(
        key_arg, timeout=None, lock_timeout=None
    ):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            # Sibling published while we queued; a namespace mutation
            # then invalidated the exact key before the grant.
            backend.store[key] = sibling
            invalidated.append(operations.invalidate_pattern(key))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", queued_pattern_invalidate_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert await load("user:55") == first
    await _drain_background_tasks()

    # One shared delete (the sibling publication) + one local eviction
    # (the forced-stale L1 copy).
    assert invalidated == [2]
    assert calls == ["user:55", "user:55"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "claim leaked after pattern invalidation"
    assert key not in _mem_cache, "fenced fallback compute resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced fallback compute rewrote shared"

    phase["queued"] = False
    assert await load("user:55") == {"v": 3, "key": "user:55"}
    assert calls == ["user:55", "user:55", "user:55"]
    assert backend.store[key] == {"v": 3, "key": "user:55"}


def test_sync_pattern_invalidation_while_queued_fences_adoption_and_compute(
    monkeypatch,
):
    """Sync twin: pattern invalidation while queued fences adoption and compute."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_pattern_queued_inval",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:56")
    key = generate_cache_key(load.cache_key_prefix, "user:56")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:56"}

    def queued_pattern_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.invalidate_pattern(key))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", queued_pattern_invalidate_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert load("user:56") == first
    _wait_for_sync_refresh()

    assert invalidated == [2]
    assert calls == ["user:56", "user:56"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "claim leaked after pattern invalidation"
    assert key not in _mem_cache, "fenced fallback compute resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced fallback compute rewrote shared"

    phase["queued"] = False
    assert load("user:56") == {"v": 3, "key": "user:56"}
    assert calls == ["user:56", "user:56", "user:56"]
    assert backend.store[key] == {"v": 3, "key": "user:56"}


# ---------------------------------------------------------------------------
# queued-publication adoption vs invalidation: last open interleavings
# ---------------------------------------------------------------------------
# Still uncovered after the sections above:
#   * the cold-miss (non-SWR) granted queued adoption fenced mid-read --
#     unlike the SWR refresh, the caller itself receives the adopted
#     value, yet nothing may be cached and the claim must be released;
#   * a claim acquire that *raises* after publish+invalidate while queued
#     -- the ``token = None`` fallback must miss the adoption and fence
#     the fallback compute, without attempting any release;
#   * a *wildcard* pattern invalidation while queued (the pattern above
#     was an exact key, which takes the direct-DEL path in operations);
#   * a post-invalidation republication landing *during* the fenced
#     fallback compute -- the compute's fenced store must not clobber
#     the republished shared copy the next reader should adopt.


@pytest.mark.asyncio
async def test_async_cold_granted_queued_adoption_racing_invalidation_is_fenced(
    monkeypatch,
):
    """Cold-miss granted queued adoption fenced by a mid-read invalidation.

    The sibling publishes while this worker queues on the claim and a
    mutation deletes the key during the adoption read. The cold caller
    still receives the adopted sibling value (the read already returned
    it), but the fenced ``_store`` must leave no L1/shared copy behind,
    no compute may run, and the granted claim must be released with its
    own token -- so the next call computes and caches afresh.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60, prefix="cwfence_cold_granted_adopt_race", cross_worker_flight=True
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:57")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:57"}

    async def queued_grant_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
            # Arm the invalidation for the adoption read that follows.
            backend.on_get = lambda: invalidated.append(operations.cache_delete(key))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", queued_grant_acquire)

    assert await load("user:57") == sibling
    assert invalidated == [True]
    assert calls == [], "fenced cold adoption recomputed"
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts == [(claim_key, refresh_token)]
    assert backend.holders == {}, "fenced cold adoption leaked its claim"
    assert key not in _mem_cache, "fenced cold adoption resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced cold adoption resurrected shared"
    assert backend.set_calls == [], "adoption re-wrote the shared tier"

    phase["queued"] = False
    assert await load("user:57") == {"v": 1, "key": "user:57"}
    assert calls == ["user:57"]
    assert backend.store[key] == {"v": 1, "key": "user:57"}
    assert backend.holders == {}


def test_sync_cold_granted_queued_adoption_racing_invalidation_is_fenced(monkeypatch):
    """Sync twin: cold granted queued adoption fenced mid-read."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60, prefix="cwfence_sync_cold_granted_adopt_race", cross_worker_flight=True
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:58")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:58"}

    def queued_grant_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
            backend.on_get = lambda: invalidated.append(operations.cache_delete(key))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", queued_grant_acquire)

    assert load("user:58") == sibling
    assert invalidated == [True]
    assert calls == [], "fenced sync cold adoption recomputed"
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts == [(claim_key, refresh_token)]
    assert backend.holders == {}, "fenced sync cold adoption leaked its claim"
    assert key not in _mem_cache, "fenced sync cold adoption resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store
    assert backend.set_calls == []

    phase["queued"] = False
    assert load("user:58") == {"v": 1, "key": "user:58"}
    assert calls == ["user:58"]
    assert backend.store[key] == {"v": 1, "key": "user:58"}
    assert backend.holders == {}


@pytest.mark.asyncio
async def test_async_acquire_raise_after_queued_invalidation_fences_fallback_compute(
    monkeypatch,
):
    """A raising claim acquire after a queued invalidation fences compute.

    The sibling publishes while this worker queues, a mutation deletes
    the key, and the claim backend then raises instead of answering.
    The falsy-token fallback must miss its adoption read and compute
    locally -- but under the pre-invalidation generation, so that
    compute's store is fenced. No token was ever held, so no release
    may be attempted and the sibling holder entry stays untouched.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_acq_raise_queued_inval",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:59")
    key = generate_cache_key(load.cache_key_prefix, "user:59")
    claim_key = decorators._cross_worker_claim_key(key)
    warm_release = list(backend.release_attempts)
    sibling = {"v": 99, "key": "user:59"}

    async def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
            backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "aacquire_lock", raising_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert await load("user:59") == first
    await _drain_background_tasks()

    assert invalidated == [True]
    # Adoption missed (the publication was deleted), so the refresh did
    # compute -- but its store was fenced by the generation bump.
    assert calls == ["user:59", "user:59"]
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced fallback compute resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced fallback compute rewrote shared"
    assert backend.set_calls == [(key, 60)]

    phase["queued"] = False
    assert await load("user:59") == {"v": 3, "key": "user:59"}
    assert calls == ["user:59", "user:59", "user:59"]
    assert backend.store[key] == {"v": 3, "key": "user:59"}
    assert backend.release_attempts == warm_release


def test_sync_acquire_raise_after_queued_invalidation_fences_fallback_compute(
    monkeypatch,
):
    """Sync twin: raising acquire + queued invalidation fences the fallback."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}
    compute_done = threading.Event()

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_acq_raise_queued_inval",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        if len(calls) > 1:
            compute_done.set()
        return {"v": len(calls), "key": key}

    first = load("user:60")
    key = generate_cache_key(load.cache_key_prefix, "user:60")
    claim_key = decorators._cross_worker_claim_key(key)
    warm_release = list(backend.release_attempts)
    sibling = {"v": 99, "key": "user:60"}

    def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
            backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", raising_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert load("user:60") == first
    # The invalidation already dropped the flight entry, so wait for the
    # fallback compute itself rather than for the flight drain.
    wait_until(
        lambda: compute_done.is_set(),
        timeout=3,
        message="sync fallback compute never ran",
    )
    _wait_for_sync_refresh()

    assert invalidated == [True]
    assert calls == ["user:60", "user:60"]
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced fallback compute resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced fallback compute rewrote shared"
    assert backend.set_calls == [(key, 60)]

    phase["queued"] = False
    assert load("user:60") == {"v": 3, "key": "user:60"}
    assert calls == ["user:60", "user:60", "user:60"]
    assert backend.store[key] == {"v": 3, "key": "user:60"}
    assert backend.release_attempts == warm_release


@pytest.mark.asyncio
async def test_async_wildcard_pattern_invalidation_while_queued_fences_adoption_and_compute(
    monkeypatch,
):
    """Wildcard pattern invalidation while queued fences adoption *and* compute.

    Same interleaving as the exact-key pattern test, but the mutation
    invalidates through a wildcard (``<prefix>:*``) pattern, which
    resolves the shared keys via ``KEYS`` instead of the exact-key
    direct-DEL path. The adoption read must still miss and the fallback
    compute must still be fenced, with the granted claim released.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_wildcard_queued_inval",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = await load("user:61")
    key = generate_cache_key(load.cache_key_prefix, "user:61")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"
    sibling = {"v": 99, "key": "user:61"}

    async def queued_wildcard_invalidate_acquire(
        key_arg, timeout=None, lock_timeout=None
    ):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.invalidate_pattern(pattern))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", queued_wildcard_invalidate_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert await load("user:61") == first
    await _drain_background_tasks()

    # One shared delete (the sibling publication) + one local eviction
    # (the forced-stale L1 copy).
    assert invalidated == [2]
    assert calls == ["user:61", "user:61"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "claim leaked after wildcard invalidation"
    assert key not in _mem_cache, "fenced fallback compute resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced fallback compute rewrote shared"

    phase["queued"] = False
    assert await load("user:61") == {"v": 3, "key": "user:61"}
    assert calls == ["user:61", "user:61", "user:61"]
    assert backend.store[key] == {"v": 3, "key": "user:61"}


def test_sync_wildcard_pattern_invalidation_while_queued_fences_adoption_and_compute(
    monkeypatch,
):
    """Sync twin: wildcard pattern invalidation while queued fences both."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_wildcard_queued_inval",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    first = load("user:62")
    key = generate_cache_key(load.cache_key_prefix, "user:62")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"
    sibling = {"v": 99, "key": "user:62"}

    def queued_wildcard_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.invalidate_pattern(pattern))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", queued_wildcard_invalidate_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert load("user:62") == first
    # The invalidation already dropped the flight entry, so poll for the
    # release itself: it runs in the finally after the fenced store attempt.
    wait_until(
        lambda: len(backend.release_attempts) > 1,
        timeout=3,
        message="fenced sync wildcard refresh never released its claim",
    )
    _wait_for_sync_refresh()

    assert invalidated == [2]
    assert calls == ["user:62", "user:62"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "claim leaked after sync wildcard invalidation"
    assert key not in _mem_cache, "fenced fallback compute resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced fallback compute rewrote shared"

    phase["queued"] = False
    assert load("user:62") == {"v": 3, "key": "user:62"}
    assert calls == ["user:62", "user:62", "user:62"]
    assert backend.store[key] == {"v": 3, "key": "user:62"}


@pytest.mark.asyncio
async def test_async_fallback_compute_does_not_clobber_post_invalidation_republication(
    monkeypatch,
):
    """A republication during the fenced fallback compute survives it.

    While queued, the sibling publishes and a mutation deletes that
    publication, so the granted refresh misses adoption and falls back
    to computing under the pre-invalidation generation. While that
    compute is blocked, a sibling republishes a *new* value from the
    post-mutation state. When the compute finishes, its fenced store
    must not overwrite the republished shared copy or install L1: the
    next reader adopts the republication without computing.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_fallback_republish",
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

    first = await load("user:63")
    key = generate_cache_key(load.cache_key_prefix, "user:63")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:63"}
    republished = {"v": 100, "key": "user:63"}

    async def queued_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", queued_invalidate_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert await load("user:63") == first
    await wait_until_async(
        lambda: started.is_set(), message="fallback compute never started"
    )

    # Post-mutation republication lands while the fenced compute runs.
    backend.store[key] = republished
    gate.set()
    await _drain_background_tasks()

    assert invalidated == [True]
    assert calls == ["user:63", "user:63"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "fenced fallback compute leaked its claim"
    assert key not in _mem_cache, "fenced fallback compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced fallback compute clobbered the republished shared copy"
    )
    assert backend.set_calls == [(key, 60)], "fenced compute re-wrote the shared tier"

    # The next reader (fresh generation) adopts the republication from
    # the shared tier without computing.
    assert await load("user:63") == republished
    assert calls == ["user:63", "user:63"]
    assert _mem_cache[key][1] == republished
    assert backend.set_calls == [(key, 60)]


def test_sync_fallback_compute_does_not_clobber_post_invalidation_republication(
    monkeypatch,
):
    """Sync twin: republication during the fenced fallback compute survives it."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_fallback_republish",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        if len(calls) > 1:
            started.set()
            gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    first = load("user:64")
    key = generate_cache_key(load.cache_key_prefix, "user:64")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:64"}
    republished = {"v": 100, "key": "user:64"}

    def queued_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", queued_invalidate_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert load("user:64") == first
    assert started.wait(timeout=3)

    backend.store[key] = republished
    gate.set()
    # The invalidation already dropped the flight entry, so poll for the
    # release itself: it runs in the finally after the fenced store attempt.
    wait_until(
        lambda: len(backend.release_attempts) > 1,
        timeout=3,
        message="fenced sync fallback compute never released its claim",
    )
    _wait_for_sync_refresh()

    assert invalidated == [True]
    assert calls == ["user:64", "user:64"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts[-1] == (claim_key, refresh_token)
    assert backend.holders == {}, "fenced sync fallback compute leaked its claim"
    assert key not in _mem_cache, "fenced sync fallback compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced sync fallback compute clobbered the republished shared copy"
    )
    assert backend.set_calls == [(key, 60)]

    assert load("user:64") == republished
    assert calls == ["user:64", "user:64"]
    assert _mem_cache[key][1] == republished
    assert backend.set_calls == [(key, 60)]


# ---------------------------------------------------------------------------
# queued-publication adoption vs invalidation: cold path + remaining branches
# ---------------------------------------------------------------------------
# Still uncovered after the sections above:
#   * the cold-miss (non-SWR) foreground twins of the queued-invalidation
#     fallback fencing -- granted and empty-token claims -- where the
#     caller itself receives the fenced compute's value but nothing may
#     be cached;
#   * a republication landing *during* the adoption read itself (the
#     sibling value was already read when the mutation deletes it and a
#     new value is published): the cold caller receives the pre-
#     invalidation sibling value, but the fenced adoption must leave the
#     republished shared copy untouched and install no L1;
#   * the empty-token SWR fallback compute racing a republication that
#     lands while that compute runs (the granted twin is above): the
#     fenced store must not clobber it, and no claim may be released.


@pytest.mark.asyncio
async def test_async_cold_granted_queued_invalidation_fences_fallback_compute(
    monkeypatch,
):
    """Cold granted claim: queued invalidation fences the foreground compute.

    The sibling publishes while this worker queues on the claim and a
    mutation deletes the key before the claim is granted. The adoption
    read misses, so the cold caller computes locally and receives that
    value -- but under the pre-invalidation generation, so nothing may
    be cached in L1 or shared. The granted claim is still released with
    its own token, and the next call computes and caches afresh.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60, prefix="cwfence_cold_granted_queued_inval", cross_worker_flight=True
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:65")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:65"}

    async def queued_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            # Sibling published while we queued; a mutation then landed
            # before the claim was granted to us.
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", queued_invalidate_acquire)

    assert await load("user:65") == {"v": 1, "key": "user:65"}
    assert invalidated == [True]
    assert calls == ["user:65"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts == [(claim_key, refresh_token)]
    assert backend.holders == {}, "fenced cold fallback compute leaked its claim"
    assert key not in _mem_cache, "fenced cold fallback compute resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced cold fallback compute rewrote shared"
    assert backend.set_calls == []

    phase["queued"] = False
    assert await load("user:65") == {"v": 2, "key": "user:65"}
    assert calls == ["user:65", "user:65"]
    assert backend.store[key] == {"v": 2, "key": "user:65"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:65"}
    assert backend.holders == {}


def test_sync_cold_granted_queued_invalidation_fences_fallback_compute(monkeypatch):
    """Sync twin: cold queued invalidation fences the foreground compute."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_queued_inval",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:66")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:66"}

    def queued_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", queued_invalidate_acquire)

    assert load("user:66") == {"v": 1, "key": "user:66"}
    assert invalidated == [True]
    assert calls == ["user:66"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts == [(claim_key, refresh_token)]
    assert backend.holders == {}, "fenced sync cold fallback compute leaked claim"
    assert key not in _mem_cache, "fenced sync cold fallback compute resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced sync cold fallback compute rewrote shared"
    assert backend.set_calls == []

    phase["queued"] = False
    assert load("user:66") == {"v": 2, "key": "user:66"}
    assert calls == ["user:66", "user:66"]
    assert backend.store[key] == {"v": 2, "key": "user:66"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:66"}
    assert backend.holders == {}


@pytest.mark.asyncio
async def test_async_cold_empty_token_queued_invalidation_fences_fallback_compute(
    monkeypatch,
):
    """Cold empty-token claim: queued invalidation fences the fallback compute.

    The sibling publishes while this worker queues for its claim, a
    mutation deletes the key, and the claim is then answered with an
    empty token. The adoption read misses (the publication is gone), so
    the cold caller computes locally and receives that value -- but
    under the pre-invalidation generation, so nothing may be cached.
    No claim was taken, so nothing may be released and the sibling
    holder entry must stay untouched.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60, prefix="cwfence_cold_empty_queued_inval", cross_worker_flight=True
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:67")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:67"}

    async def empty_token_queued_invalidate_acquire(
        key_arg, timeout=None, lock_timeout=None
    ):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            # Sibling published while we queued; a mutation then landed
            # before the claim was answered (empty) to us.
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
            backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_queued_invalidate_acquire)

    assert await load("user:67") == {"v": 1, "key": "user:67"}
    assert invalidated == [True]
    assert calls == ["user:67"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced cold empty fallback compute resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced cold empty fallback rewrote shared"
    assert backend.set_calls == []

    phase["queued"] = False
    assert await load("user:67") == {"v": 2, "key": "user:67"}
    assert calls == ["user:67", "user:67"]
    assert backend.store[key] == {"v": 2, "key": "user:67"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:67"}
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


def test_sync_cold_empty_token_queued_invalidation_fences_fallback_compute(
    monkeypatch,
):
    """Sync twin: cold empty-token queued invalidation fences the fallback."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60, prefix="cwfence_sync_cold_empty_queued_inval", cross_worker_flight=True
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:68")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:68"}

    def empty_token_queued_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
            backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_queued_invalidate_acquire)

    assert load("user:68") == {"v": 1, "key": "user:68"}
    assert invalidated == [True]
    assert calls == ["user:68"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced sync cold empty fallback resurrected L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced sync cold empty fallback rewrote shared"
    assert backend.set_calls == []

    phase["queued"] = False
    assert load("user:68") == {"v": 2, "key": "user:68"}
    assert calls == ["user:68", "user:68"]
    assert backend.store[key] == {"v": 2, "key": "user:68"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:68"}
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


@pytest.mark.asyncio
async def test_async_cold_granted_adoption_racing_republication_is_fenced(
    monkeypatch,
):
    """Cold granted adoption fenced by a mid-read invalidation + republication.

    The sibling publishes while this worker queues on the claim. During
    the adoption read -- after the shared read has already returned the
    sibling value -- a mutation deletes that publication and a sibling
    republishes a *new* value from the post-mutation state. The cold
    caller still receives the pre-invalidation sibling value the read
    returned, but the fenced ``_store`` must install no L1 and must
    leave the republished shared copy untouched: the next call adopts
    the republication from shared without computing.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60, prefix="cwfence_cold_granted_adopt_republish", cross_worker_flight=True
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:69")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:69"}
    republished = {"v": 100, "key": "user:69"}

    async def queued_grant_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling

            def invalidate_and_republish():
                invalidated.append(operations.cache_delete(key))
                backend.store[key] = republished

            # Arm the mutation + republication for the adoption read.
            backend.on_get = invalidate_and_republish
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", queued_grant_acquire)

    assert await load("user:69") == sibling
    assert invalidated == [True]
    assert calls == [], "fenced cold republication adoption recomputed"
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts == [(claim_key, refresh_token)]
    assert backend.holders == {}, "fenced cold republication adoption leaked claim"
    assert key not in _mem_cache, "fenced cold adoption installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced cold adoption clobbered the republished shared copy"
    )
    assert backend.set_calls == [], "adoption re-wrote the shared tier"

    phase["queued"] = False
    assert await load("user:69") == republished
    assert calls == [], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == [], "shared-hit recovery re-wrote the shared tier"


def test_sync_cold_granted_adoption_racing_republication_is_fenced(monkeypatch):
    """Sync twin: cold granted adoption raced by mid-read republication."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_adopt_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:70")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:70"}
    republished = {"v": 100, "key": "user:70"}

    def queued_grant_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling

            def invalidate_and_republish():
                invalidated.append(operations.cache_delete(key))
                backend.store[key] = republished

            backend.on_get = invalidate_and_republish
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", queued_grant_acquire)

    assert load("user:70") == sibling
    assert invalidated == [True]
    assert calls == [], "fenced sync cold republication adoption recomputed"
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts == [(claim_key, refresh_token)]
    assert backend.holders == {}, "fenced sync cold adoption leaked its claim"
    assert key not in _mem_cache, "fenced sync cold adoption installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced sync cold adoption clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    phase["queued"] = False
    assert load("user:70") == republished
    assert calls == []
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


@pytest.mark.asyncio
async def test_async_empty_token_fallback_compute_does_not_clobber_republication(
    monkeypatch,
):
    """Empty-token fallback compute must not clobber a mid-compute republication.

    While queued, the sibling publishes and a mutation deletes that
    publication, so the empty-token refresh misses adoption and falls
    back to computing locally under the pre-invalidation generation.
    While that compute is blocked, a sibling republishes a *new* value
    from the post-mutation state. When the compute finishes, its fenced
    store must not overwrite the republished shared copy or install
    L1, no claim may be released, and the next reader adopts the
    republication without computing.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_empty_fallback_republish",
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

    first = await load("user:71")
    key = generate_cache_key(load.cache_key_prefix, "user:71")
    claim_key = decorators._cross_worker_claim_key(key)
    warm_release = list(backend.release_attempts)
    sibling = {"v": 99, "key": "user:71"}
    republished = {"v": 100, "key": "user:71"}

    async def empty_token_queued_invalidate_acquire(
        key_arg, timeout=None, lock_timeout=None
    ):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            # Sibling published while we queued; a mutation then landed
            # before the claim was answered (empty) to us.
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
            backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_queued_invalidate_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    assert await load("user:71") == first
    await wait_until_async(
        lambda: started.is_set(), message="empty-token fallback compute never started"
    )

    # Post-mutation republication lands while the fenced compute runs.
    backend.store[key] = republished
    gate.set()
    await _drain_background_tasks()

    assert invalidated == [True]
    assert calls == ["user:71", "user:71"]
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced empty fallback compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced empty fallback compute clobbered the republished shared copy"
    )
    assert backend.set_calls == [(key, 60)], "fenced compute re-wrote the shared tier"

    # The next reader (fresh generation) adopts the republication from
    # the shared tier without computing.
    assert await load("user:71") == republished
    assert calls == ["user:71", "user:71"]
    assert _mem_cache[key][1] == republished
    assert backend.set_calls == [(key, 60)]


def test_sync_empty_token_fallback_compute_does_not_clobber_republication(monkeypatch):
    """Sync twin: empty-token fallback compute vs mid-compute republication."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        l1_ttl=2,
        stale_ttl=3,
        prefix="cwfence_sync_empty_fallback_republish",
        single_flight=True,
        stale_while_revalidate=True,
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        if len(calls) > 1:
            started.set()
            gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    first = load("user:72")
    key = generate_cache_key(load.cache_key_prefix, "user:72")
    claim_key = decorators._cross_worker_claim_key(key)
    warm_release = list(backend.release_attempts)
    sibling = {"v": 99, "key": "user:72"}
    republished = {"v": 100, "key": "user:72"}

    def empty_token_queued_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
            backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_queued_invalidate_acquire)
    backend.store.pop(key, None)
    _force_stale(key, first)

    # The falsy branch releases nothing and the invalidation already
    # dropped the flight entry, so completion is observed via the
    # refresh thread exiting (which happens after its fenced store).
    baseline_threads = set(threading.enumerate())
    assert load("user:72") == first
    assert started.wait(timeout=3)

    backend.store[key] = republished
    gate.set()
    wait_until(
        lambda: set(threading.enumerate()) <= baseline_threads,
        timeout=3,
        message="fenced sync empty fallback compute never finished",
    )
    _wait_for_sync_refresh()

    assert invalidated == [True]
    assert calls == ["user:72", "user:72"]
    assert backend.release_attempts == warm_release, "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced sync empty fallback compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced sync empty fallback compute clobbered the republished shared copy"
    )
    assert backend.set_calls == [(key, 60)]

    assert load("user:72") == republished
    assert calls == ["user:72", "user:72"]
    assert _mem_cache[key][1] == republished
    assert backend.set_calls == [(key, 60)]


# ---------------------------------------------------------------------------
# cold foreground fallback/adoption vs republication during compute/read
# ---------------------------------------------------------------------------
# Still uncovered after the sections above:
#   * the cold-miss (non-SWR) granted and empty-token fallback computes
#     racing a republication that lands while the *foreground* compute
#     itself runs (the SWR background twins are above): the cold caller
#     still receives its computed value, but the fenced store must not
#     clobber the republished shared copy or install L1;
#   * the cold empty-token adoption raced by a mid-read invalidation
#     plus republication (the cold granted twin is above): the caller
#     receives the pre-invalidation sibling value, the republished
#     shared copy survives untouched, and no claim is released.


@pytest.mark.asyncio
async def test_async_cold_granted_fallback_compute_does_not_clobber_republication(
    monkeypatch,
):
    """Cold granted fallback compute must not clobber a mid-compute republication.

    The sibling publishes while this worker queues on the claim and a
    mutation deletes that publication before the claim is granted. The
    adoption read misses, so the cold caller computes locally under the
    pre-invalidation generation. While that foreground compute is
    blocked, a sibling republishes a *new* value from the post-mutation
    state. When the compute finishes, its fenced store must not
    overwrite the republished shared copy or install L1, the granted
    claim is released with its own token, and the next call adopts the
    republication without computing.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_compute_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:73")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:73"}
    republished = {"v": 100, "key": "user:73"}

    async def queued_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", queued_invalidate_acquire)

    task = asyncio.create_task(load("user:73"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted fallback compute never started"
    )

    # Post-mutation republication lands while the fenced compute runs.
    backend.store[key] = republished
    gate.set()

    assert await task == {"v": 1, "key": "user:73"}
    assert invalidated == [True]
    assert calls == ["user:73"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts == [(claim_key, refresh_token)]
    assert backend.holders == {}, "fenced cold granted compute leaked its claim"
    assert key not in _mem_cache, "fenced cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == [], "fenced cold granted compute re-wrote shared"

    phase["queued"] = False
    assert await load("user:73") == republished
    assert calls == ["user:73"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


def test_sync_cold_granted_fallback_compute_does_not_clobber_republication(monkeypatch):
    """Sync twin: cold granted foreground compute vs mid-compute republication."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_compute_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:74")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:74"}
    republished = {"v": 100, "key": "user:74"}

    def queued_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", queued_invalidate_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:74")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted fallback compute never started"

    # Post-mutation republication lands while the fenced compute runs.
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted fallback compute never finished"
    assert "error" not in outcome, (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:74"}
    assert invalidated == [True]
    assert calls == ["user:74"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts == [(claim_key, refresh_token)]
    assert backend.holders == {}, "fenced sync cold granted compute leaked its claim"
    assert key not in _mem_cache, "fenced sync cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced sync cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    phase["queued"] = False
    assert load("user:74") == republished
    assert calls == ["user:74"]
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


@pytest.mark.asyncio
async def test_async_cold_empty_token_fallback_compute_does_not_clobber_republication(
    monkeypatch,
):
    """Cold empty-token fallback compute must not clobber a mid-compute republication.

    The sibling publishes while this worker queues for its claim, a
    mutation deletes that publication, and the claim is then answered
    with an empty token. The adoption read misses, so the cold caller
    computes locally under the pre-invalidation generation. While that
    foreground compute is blocked, a sibling republishes a *new* value
    from the post-mutation state. When the compute finishes, its fenced
    store must not overwrite the republished shared copy or install L1,
    no claim may be released, and the next call adopts the
    republication without computing.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60, prefix="cwfence_cold_empty_compute_republish", cross_worker_flight=True
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:75")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:75"}
    republished = {"v": 100, "key": "user:75"}

    async def empty_token_queued_invalidate_acquire(
        key_arg, timeout=None, lock_timeout=None
    ):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
            backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_queued_invalidate_acquire)

    task = asyncio.create_task(load("user:75"))
    await wait_until_async(
        lambda: started.is_set(), message="cold empty fallback compute never started"
    )

    # Post-mutation republication lands while the fenced compute runs.
    backend.store[key] = republished
    gate.set()

    assert await task == {"v": 1, "key": "user:75"}
    assert invalidated == [True]
    assert calls == ["user:75"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced cold empty compute clobbered the republished shared copy"
    )
    assert backend.set_calls == [], "fenced cold empty compute re-wrote shared"

    phase["queued"] = False
    assert await load("user:75") == republished
    assert calls == ["user:75"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


def test_sync_cold_empty_token_fallback_compute_does_not_clobber_republication(
    monkeypatch,
):
    """Sync twin: cold empty-token foreground compute vs mid-compute republication."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_empty_compute_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:76")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:76"}
    republished = {"v": 100, "key": "user:76"}

    def empty_token_queued_invalidate_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
            backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_queued_invalidate_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:76")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold empty fallback compute never started"

    # Post-mutation republication lands while the fenced compute runs.
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold empty fallback compute never finished"
    assert "error" not in outcome, (
        f"sync cold empty compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:76"}
    assert invalidated == [True]
    assert calls == ["user:76"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced sync cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced sync cold empty compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    phase["queued"] = False
    assert load("user:76") == republished
    assert calls == ["user:76"]
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


@pytest.mark.asyncio
async def test_async_cold_empty_token_adoption_racing_republication_is_fenced(
    monkeypatch,
):
    """Cold empty-token adoption fenced by a mid-read invalidation + republication.

    The sibling publishes while this worker queues for its claim and the
    claim is answered with an empty token. During the adoption read --
    after the shared read has already returned the sibling value -- a
    mutation deletes that publication and a sibling republishes a *new*
    value from the post-mutation state. The cold caller still receives
    the pre-invalidation sibling value the read returned, but the fenced
    ``_store`` must install no L1 and must leave the republished shared
    copy untouched; no claim may be released, and the next call adopts
    the republication from shared without computing.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60, prefix="cwfence_cold_empty_adopt_republish", cross_worker_flight=True
    )
    async def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:77")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:77"}
    republished = {"v": 100, "key": "user:77"}

    async def empty_token_queued_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            backend.store[key] = sibling

            def invalidate_and_republish():
                invalidated.append(operations.cache_delete(key))
                backend.store[key] = republished

            # Arm the mutation + republication for the adoption read.
            backend.on_get = invalidate_and_republish
            backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_queued_acquire)

    assert await load("user:77") == sibling
    assert invalidated == [True]
    assert calls == [], "fenced cold empty adoption recomputed"
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced cold empty adoption installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced cold empty adoption clobbered the republished shared copy"
    )
    assert backend.set_calls == [], "adoption re-wrote the shared tier"

    phase["queued"] = False
    assert await load("user:77") == republished
    assert calls == [], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == [], "shared-hit recovery re-wrote the shared tier"
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


def test_sync_cold_empty_token_adoption_racing_republication_is_fenced(monkeypatch):
    """Sync twin: cold empty-token adoption raced by mid-read republication."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_empty_adopt_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:78")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:78"}
    republished = {"v": 100, "key": "user:78"}

    def empty_token_queued_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            backend.store[key] = sibling

            def invalidate_and_republish():
                invalidated.append(operations.cache_delete(key))
                backend.store[key] = republished

            backend.on_get = invalidate_and_republish
            backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_queued_acquire)

    assert load("user:78") == sibling
    assert invalidated == [True]
    assert calls == [], "fenced sync cold empty adoption recomputed"
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced sync cold empty adoption installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced sync cold empty adoption clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    phase["queued"] = False
    assert load("user:78") == republished
    assert calls == []
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


# ---------------------------------------------------------------------------
# cold foreground fallback vs mid-compute invalidation + republication;
# cold acquire-raise fallback vs republication during compute
# ---------------------------------------------------------------------------
# Still uncovered after the section above:
#   * the cold granted and empty-token fallback computes fenced by an
#     invalidation that lands while the foreground compute itself runs
#     (not while queued, as above), with a sibling republishing a *new*
#     value from the post-mutation state during that same compute: the
#     caller still receives its computed value, but the fenced store
#     must not clobber the republished shared copy or install L1;
#   * the cold-path twin of the raising-acquire fallback (the SWR twin
#     is above) racing a republication that lands while its gated
#     foreground compute runs: no token was ever held, so no release
#     may be attempted and the sibling holder entry must stay untouched.


@pytest.mark.asyncio
async def test_async_cold_granted_compute_fenced_by_mid_compute_republication(
    monkeypatch,
):
    """Cold granted compute fenced by a mid-compute invalidation + republication.

    The claim is granted cleanly and the adoption read misses, so the
    cold caller is inside its foreground compute (under the generation
    captured at entry) when a mutation deletes the key and a sibling
    republishes a *new* value from the post-mutation state. The caller
    still receives its computed value, but the fenced store must not
    overwrite the republished shared copy or install L1; the granted
    claim is released with its own token, and the next call adopts the
    republication without computing.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_midcompute_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:79")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:79"}

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:79"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Mutation + post-mutation republication land mid-compute.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()

    assert await task == {"v": 1, "key": "user:79"}
    assert invalidated == [True]
    assert calls == ["user:79"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts == [(claim_key, refresh_token)]
    assert backend.holders == {}, "fenced cold granted compute leaked its claim"
    assert key not in _mem_cache, "fenced cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == [], "fenced cold granted compute re-wrote shared"

    assert await load("user:79") == republished
    assert calls == ["user:79"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


def test_sync_cold_granted_compute_fenced_by_mid_compute_republication(monkeypatch):
    """Sync twin: cold granted compute fenced by mid-compute republication."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_midcompute_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:80")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:80"}

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:80")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Mutation + post-mutation republication land mid-compute.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "error" not in outcome, (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:80"}
    assert invalidated == [True]
    assert calls == ["user:80"]
    refresh_token = backend.issued_tokens[-1]
    assert backend.release_attempts == [(claim_key, refresh_token)]
    assert backend.holders == {}, "fenced sync cold granted compute leaked its claim"
    assert key not in _mem_cache, "fenced sync cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced sync cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    assert load("user:80") == republished
    assert calls == ["user:80"]
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


@pytest.mark.asyncio
async def test_async_cold_empty_token_compute_fenced_by_mid_compute_republication(
    monkeypatch,
):
    """Cold empty-token compute fenced by a mid-compute invalidation + republication.

    The claim is answered with an empty token and the adoption read
    misses, so the cold caller is inside its foreground fallback
    compute (under the generation captured at entry) when a mutation
    deletes the key and a sibling republishes a *new* value from the
    post-mutation state. The caller still receives its computed value,
    but the fenced store must not overwrite the republished shared copy
    or install L1, no claim may be released, and the next call adopts
    the republication without computing.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_empty_midcompute_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:81")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:81"}

    async def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_acquire)

    task = asyncio.create_task(load("user:81"))
    await wait_until_async(
        lambda: started.is_set(), message="cold empty-token compute never started"
    )

    # Mutation + post-mutation republication land mid-compute.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()

    assert await task == {"v": 1, "key": "user:81"}
    assert invalidated == [True]
    assert calls == ["user:81"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced cold empty compute clobbered the republished shared copy"
    )
    assert backend.set_calls == [], "fenced cold empty compute re-wrote shared"

    assert await load("user:81") == republished
    assert calls == ["user:81"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


def test_sync_cold_empty_token_compute_fenced_by_mid_compute_republication(monkeypatch):
    """Sync twin: cold empty-token compute fenced by mid-compute republication."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_empty_midcompute_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:82")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:82"}

    def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:82")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold empty-token compute never started"

    # Mutation + post-mutation republication land mid-compute.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold empty-token compute never finished"
    assert "error" not in outcome, (
        f"sync cold empty-token compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:82"}
    assert invalidated == [True]
    assert calls == ["user:82"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced sync cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced sync cold empty compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    assert load("user:82") == republished
    assert calls == ["user:82"]
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


@pytest.mark.asyncio
async def test_async_cold_acquire_raise_fallback_compute_does_not_clobber_republication(
    monkeypatch,
):
    """Cold raising acquire: gated fallback compute must not clobber a republication.

    The sibling publishes while this worker queues, a mutation deletes
    that publication, and the claim backend then raises instead of
    answering. The adoption read misses, so the cold caller computes
    locally under the pre-invalidation generation. While that gated
    foreground compute runs, a sibling republishes a *new* value from
    the post-mutation state. The caller still receives its computed
    value, but the fenced store must not overwrite the republished
    shared copy or install L1, no release may be attempted (no token
    was ever held), and the next call adopts the republication.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_acq_raise_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:83")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:83"}
    republished = {"v": 100, "key": "user:83"}

    async def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
            backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "aacquire_lock", raising_acquire)

    task = asyncio.create_task(load("user:83"))
    await wait_until_async(
        lambda: started.is_set(), message="cold acquire-raise compute never started"
    )

    # Post-mutation republication lands while the fenced compute runs.
    backend.store[key] = republished
    gate.set()

    assert await task == {"v": 1, "key": "user:83"}
    assert invalidated == [True]
    assert calls == ["user:83"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced cold acquire-raise compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced cold acquire-raise compute clobbered the republished shared copy"
    )
    assert backend.set_calls == [], "fenced cold acquire-raise compute re-wrote shared"

    phase["queued"] = False
    assert await load("user:83") == republished
    assert calls == ["user:83"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


def test_sync_cold_acquire_raise_fallback_compute_does_not_clobber_republication(
    monkeypatch,
):
    """Sync twin: cold raising-acquire compute vs mid-compute republication."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    phase = {"queued": True}
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_acq_raise_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:84")
    claim_key = decorators._cross_worker_claim_key(key)
    sibling = {"v": 99, "key": "user:84"}
    republished = {"v": 100, "key": "user:84"}

    def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        if phase["queued"]:
            backend.store[key] = sibling
            invalidated.append(operations.cache_delete(key))
            backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", raising_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:84")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold acquire-raise compute never started"

    # Post-mutation republication lands while the fenced compute runs.
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold acquire-raise compute never finished"
    assert "error" not in outcome, (
        f"sync cold acquire-raise compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:84"}
    assert invalidated == [True]
    assert calls == ["user:84"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced sync cold acquire-raise compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced sync cold acquire-raise compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    phase["queued"] = False
    assert load("user:84") == republished
    assert calls == ["user:84"]
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


# ---------------------------------------------------------------------------
# cold granted/empty mid-compute invalidation without republication;
# cold clean acquire-raise vs mid-compute invalidation + republication
# ---------------------------------------------------------------------------
# Still uncovered after the section above:
#   * the cold granted and empty-token computes fenced by a mid-compute
#     invalidation that *no* republication follows (the twins above all
#     add one): the caller still receives its computed value, but
#     nothing may be cached anywhere, and the next call recomputes and
#     caches afresh under the post-invalidation generation;
#   * the cold acquire-raise fallback whose acquire raises *cleanly*
#     (no queued publication/invalidation, unlike the twin above),
#     fenced by an invalidation landing while its gated foreground
#     compute runs, with a post-mutation republication during that
#     same compute: no release may be attempted and the sibling holder
#     entry must stay untouched.


@pytest.mark.asyncio
async def test_async_cold_granted_compute_fenced_by_mid_compute_invalidation(
    monkeypatch,
):
    """Cold granted compute fenced by a mid-compute invalidation alone.

    The claim is granted cleanly and the adoption read misses, so the
    cold caller is inside its foreground compute (under the generation
    captured at entry) when a mutation deletes the key and nothing
    republishes. The caller still receives its computed value, but the
    fenced store must leave both tiers empty; the granted claim is
    released with its own token, and the next call recomputes and
    caches afresh.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_midcompute_norepublish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:85")
    claim_key = decorators._cross_worker_claim_key(key)

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:85"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Mutation lands mid-compute; nothing republishes afterwards.
    invalidated.append(operations.cache_delete(key))
    gate.set()

    assert await task == {"v": 1, "key": "user:85"}
    assert invalidated == [True]
    assert calls == ["user:85"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {}, "fenced cold granted compute leaked its claim"
    assert key not in _mem_cache, "fenced cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced cold granted compute re-wrote shared"
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches.
    assert await load("user:85") == {"v": 2, "key": "user:85"}
    assert calls == ["user:85", "user:85"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:85"}
    assert backend.store[key] == {"v": 2, "key": "user:85"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_granted_compute_fenced_by_mid_compute_invalidation(monkeypatch):
    """Sync twin: cold granted compute fenced by mid-compute invalidation alone."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_midcompute_norepublish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:86")
    claim_key = decorators._cross_worker_claim_key(key)

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:86")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Mutation lands mid-compute; nothing republishes afterwards.
    invalidated.append(operations.cache_delete(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "error" not in outcome, (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:86"}
    assert invalidated == [True]
    assert calls == ["user:86"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {}, "fenced sync cold granted compute leaked its claim"
    assert key not in _mem_cache, "fenced sync cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced sync cold granted compute re-wrote shared"
    assert backend.set_calls == []

    assert load("user:86") == {"v": 2, "key": "user:86"}
    assert calls == ["user:86", "user:86"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:86"}
    assert backend.store[key] == {"v": 2, "key": "user:86"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_empty_token_compute_fenced_by_mid_compute_invalidation(
    monkeypatch,
):
    """Cold empty-token compute fenced by a mid-compute invalidation alone.

    The claim is answered with an empty token and the adoption read
    misses, so the cold caller is inside its foreground fallback
    compute (under the generation captured at entry) when a mutation
    deletes the key and nothing republishes. The caller still receives
    its computed value, but the fenced store must leave both tiers
    empty, no claim may be released, and the next call recomputes and
    caches afresh.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_empty_midcompute_norepublish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:87")
    claim_key = decorators._cross_worker_claim_key(key)

    async def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_acquire)

    task = asyncio.create_task(load("user:87"))
    await wait_until_async(
        lambda: started.is_set(), message="cold empty-token compute never started"
    )

    # Mutation lands mid-compute; nothing republishes afterwards.
    invalidated.append(operations.cache_delete(key))
    gate.set()

    assert await task == {"v": 1, "key": "user:87"}
    assert invalidated == [True]
    assert calls == ["user:87"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced cold empty compute re-wrote shared"
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches.
    assert await load("user:87") == {"v": 2, "key": "user:87"}
    assert calls == ["user:87", "user:87"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:87"}
    assert backend.store[key] == {"v": 2, "key": "user:87"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_empty_token_compute_fenced_by_mid_compute_invalidation(monkeypatch):
    """Sync twin: cold empty-token compute fenced by mid-compute invalidation alone."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_empty_midcompute_norepublish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:88")
    claim_key = decorators._cross_worker_claim_key(key)

    def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:88")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold empty-token compute never started"

    # Mutation lands mid-compute; nothing republishes afterwards.
    invalidated.append(operations.cache_delete(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold empty-token compute never finished"
    assert "error" not in outcome, (
        f"sync cold empty-token compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:88"}
    assert invalidated == [True]
    assert calls == ["user:88"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced sync cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced sync cold empty compute re-wrote shared"
    assert backend.set_calls == []

    assert load("user:88") == {"v": 2, "key": "user:88"}
    assert calls == ["user:88", "user:88"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:88"}
    assert backend.store[key] == {"v": 2, "key": "user:88"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_clean_acquire_raise_fenced_by_mid_compute_republication(
    monkeypatch,
):
    """Cold clean raising acquire: mid-compute invalidation + republication.

    The claim backend raises immediately -- no queued publication or
    invalidation has happened -- and the adoption read misses, so the
    cold caller computes locally under the generation captured at
    entry. While that gated foreground compute runs, a mutation
    deletes the key and a sibling republishes a *new* value from the
    post-mutation state. The caller still receives its computed
    value, but the fenced store must not overwrite the republished
    shared copy or install L1, no release may be attempted (no token
    was ever held), and the next call adopts the republication.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_acq_raise_midcompute_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:89")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:89"}

    async def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "aacquire_lock", raising_acquire)

    task = asyncio.create_task(load("user:89"))
    await wait_until_async(
        lambda: started.is_set(),
        message="cold clean acquire-raise compute never started",
    )

    # Mutation + post-mutation republication land mid-compute.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()

    assert await task == {"v": 1, "key": "user:89"}
    assert invalidated == [True]
    assert calls == ["user:89"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced cold clean acquire-raise compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced cold clean acquire-raise compute clobbered the republished shared copy"
    )
    assert backend.set_calls == [], (
        "fenced cold clean acquire-raise compute re-wrote shared"
    )

    assert await load("user:89") == republished
    assert calls == ["user:89"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


def test_sync_cold_clean_acquire_raise_fenced_by_mid_compute_republication(monkeypatch):
    """Sync twin: cold clean raising acquire vs mid-compute invalidation + republication."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_acq_raise_midcompute_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:90")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:90"}

    def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", raising_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:90")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), (
        "sync cold clean acquire-raise compute never started"
    )

    # Mutation + post-mutation republication land mid-compute.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold clean acquire-raise compute never finished"
    assert "error" not in outcome, (
        f"sync cold clean acquire-raise compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:90"}
    assert invalidated == [True]
    assert calls == ["user:90"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "fenced sync cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced sync cold clean acquire-raise compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    assert load("user:90") == republished
    assert calls == ["user:90"]
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


# ---------------------------------------------------------------------------
# Clean cold matrix completion: raising acquire fenced by invalidation
# alone, a raising release on the fenced granted compute, and a raising
# (fenced) granted compute itself
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_cold_clean_acquire_raise_fenced_by_mid_compute_invalidation(
    monkeypatch,
):
    """Cold clean raising acquire fenced by a mid-compute invalidation alone.

    The claim backend raises immediately -- no queued publication or
    invalidation has happened -- and the adoption read misses, so the
    cold caller computes locally under the generation captured at
    entry. While that gated foreground compute runs, a mutation deletes
    the key and nothing republishes. The caller still receives its
    computed value, but the fenced store must leave both tiers empty,
    no release may be attempted (no token was ever held), and the next
    call recomputes and caches afresh under the post-invalidation
    generation. This is the invalidation-alone twin of the clean
    acquire-raise republication cell above, completing the
    granted/empty/raising x invalidation-alone/invalidation+republication
    cold matrix.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_acq_raise_midcompute_norepublish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:91")
    claim_key = decorators._cross_worker_claim_key(key)

    async def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "aacquire_lock", raising_acquire)

    task = asyncio.create_task(load("user:91"))
    await wait_until_async(
        lambda: started.is_set(),
        message="cold clean acquire-raise compute never started",
    )

    # Mutation lands mid-compute; nothing republishes afterwards.
    invalidated.append(operations.cache_delete(key))
    gate.set()

    assert await task == {"v": 1, "key": "user:91"}
    assert invalidated == [True]
    assert calls == ["user:91"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "fenced cold clean acquire-raise compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "fenced cold clean acquire-raise compute rewrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches.
    assert await load("user:91") == {"v": 2, "key": "user:91"}
    assert calls == ["user:91", "user:91"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:91"}
    assert backend.store[key] == {"v": 2, "key": "user:91"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_clean_acquire_raise_fenced_by_mid_compute_invalidation(monkeypatch):
    """Sync twin: clean raising acquire fenced by mid-compute invalidation alone."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_acq_raise_midcompute_norepublish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:92")
    claim_key = decorators._cross_worker_claim_key(key)

    def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", raising_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:92")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), (
        "sync cold clean acquire-raise compute never started"
    )

    # Mutation lands mid-compute; nothing republishes afterwards.
    invalidated.append(operations.cache_delete(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold clean acquire-raise compute never finished"
    assert "error" not in outcome, (
        f"sync cold clean acquire-raise compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:92"}
    assert invalidated == [True]
    assert calls == ["user:92"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "fenced sync cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "fenced sync cold clean acquire-raise compute rewrote shared"
    )
    assert backend.set_calls == []

    assert load("user:92") == {"v": 2, "key": "user:92"}
    assert calls == ["user:92", "user:92"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:92"}
    assert backend.store[key] == {"v": 2, "key": "user:92"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_granted_fenced_compute_with_raising_release(
    monkeypatch,
):
    """Cold granted compute fenced by invalidation alone; its release raises.

    The claim is granted cleanly and the cold caller is inside its
    foreground compute when a mutation deletes the key and nothing
    republishes; the release backend then raises on the ``finally``
    release. The caller must still receive its computed value (the
    release failure is swallowed, as on the SWR path), the fenced
    store must leave both tiers empty, and the release must have been
    attempted with the granted token -- so the claim visibly stays
    held by that token until the next call re-acquires it, recomputes,
    caches afresh, and releases the new token cleanly.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_midcompute_release_raise",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:93")
    claim_key = decorators._cross_worker_claim_key(key)

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:93"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Mutation lands mid-compute; nothing republishes afterwards.
    invalidated.append(operations.cache_delete(key))
    gate.set()

    assert await task == {"v": 1, "key": "user:93"}
    assert invalidated == [True]
    assert calls == ["user:93"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "fenced cold granted compute did not attempt its token-guarded release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "fenced cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced cold granted compute rewrote shared"
    assert backend.set_calls == []

    # With releases working again, the next call recomputes, caches, and
    # releases its own (new) token; the leaked first claim is superseded.
    backend.fail_release_async = False
    assert await load("user:93") == {"v": 2, "key": "user:93"}
    assert calls == ["user:93", "user:93"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.issued_tokens[-1] != first_token
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:93"}
    assert backend.store[key] == {"v": 2, "key": "user:93"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_granted_fenced_compute_with_raising_release(monkeypatch):
    """Sync twin: fenced cold granted compute whose release raises."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_midcompute_release_raise",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:94")
    claim_key = decorators._cross_worker_claim_key(key)

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:94")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Mutation lands mid-compute; nothing republishes afterwards.
    invalidated.append(operations.cache_delete(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "error" not in outcome, (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:94"}
    assert invalidated == [True]
    assert calls == ["user:94"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "fenced sync cold granted compute did not attempt its release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "fenced sync cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "fenced sync cold granted compute rewrote shared"
    assert backend.set_calls == []

    backend.fail_release_sync = False
    assert load("user:94") == {"v": 2, "key": "user:94"}
    assert calls == ["user:94", "user:94"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.issued_tokens[-1] != first_token
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:94"}
    assert backend.store[key] == {"v": 2, "key": "user:94"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_granted_compute_error_fenced_by_mid_compute_invalidation(
    monkeypatch,
):
    """Cold granted compute raises after a mid-compute invalidation.

    The claim is granted cleanly and the cold caller is inside its
    gated foreground compute when a mutation deletes the key; the
    compute then raises instead of returning. The error must propagate
    to the caller unmasked, the granted claim must still be released
    with its own token from ``finally`` (the release must not be
    skipped just because the store was fenced/skipped), nothing may be
    cached in either tier, and the next call recomputes and caches
    afresh under the post-invalidation generation.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_midcompute_compute_error",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:95")
    claim_key = decorators._cross_worker_claim_key(key)

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:95"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Mutation lands mid-compute; the compute then raises.
    invalidated.append(operations.cache_delete(key))
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    assert invalidated == [True]
    assert calls == ["user:95"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {}, "compute-error cold granted compute leaked its claim"
    assert key not in _mem_cache, "failed cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "failed cold granted compute rewrote shared"
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches.
    assert await load("user:95") == {"v": 2, "key": "user:95"}
    assert calls == ["user:95", "user:95"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:95"}
    assert backend.store[key] == {"v": 2, "key": "user:95"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_granted_compute_error_fenced_by_mid_compute_invalidation(
    monkeypatch,
):
    """Sync twin: fenced cold granted compute that itself raises."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_midcompute_compute_error",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:96")
    claim_key = decorators._cross_worker_claim_key(key)

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:96")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Mutation lands mid-compute; the compute then raises.
    invalidated.append(operations.cache_delete(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    assert invalidated == [True]
    assert calls == ["user:96"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {}, (
        "compute-error sync cold granted compute leaked its claim"
    )
    assert key not in _mem_cache, "failed sync cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "failed sync cold granted compute rewrote shared"
    assert backend.set_calls == []

    assert load("user:96") == {"v": 2, "key": "user:96"}
    assert calls == ["user:96", "user:96"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:96"}
    assert backend.store[key] == {"v": 2, "key": "user:96"}
    assert backend.set_calls == [(key, 60)]


# ---------------------------------------------------------------------------
# Clean cold compute-error completion: granted compute raising after a
# mid-compute invalidation + republication, empty-token and cleanly
# raising-acquire computes raising after a mid-compute invalidation
# alone, and a granted compute raising while its release also raises
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_cold_granted_compute_error_fenced_by_mid_compute_republication(
    monkeypatch,
):
    """Cold granted compute raises after mid-compute invalidation + republication.

    The claim is granted cleanly and the cold caller is inside its
    gated foreground compute when a mutation deletes the key and a
    sibling republishes a new value; the compute then raises instead
    of returning. The error must propagate unmasked, the granted claim
    must still be released with its own token from ``finally``, the
    failed compute must not clobber the republished shared copy or
    install L1, and the next call adopts the republication without
    recomputing. This is the republication twin of the granted
    compute-error invalidation-alone cell above.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_midcompute_error_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:97")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:97"}

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:97"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Mutation + post-mutation republication land mid-compute; the
    # compute then raises.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    assert invalidated == [True]
    assert calls == ["user:97"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {}, "compute-error cold granted compute leaked its claim"
    assert key not in _mem_cache, "failed cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert await load("user:97") == republished
    assert calls == ["user:97"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {}


def test_sync_cold_granted_compute_error_fenced_by_mid_compute_republication(
    monkeypatch,
):
    """Sync twin: granted compute raising after invalidation + republication."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_midcompute_error_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:98")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:98"}

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:98")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Mutation + post-mutation republication land mid-compute; the
    # compute then raises.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    assert invalidated == [True]
    assert calls == ["user:98"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {}, (
        "compute-error sync cold granted compute leaked its claim"
    )
    assert key not in _mem_cache, "failed sync cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed sync cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert load("user:98") == republished
    assert calls == ["user:98"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {}


@pytest.mark.asyncio
async def test_async_cold_empty_token_compute_error_fenced_by_mid_compute_invalidation(
    monkeypatch,
):
    """Cold empty-token compute raises after a mid-compute invalidation alone.

    The claim is answered with an empty token and the adoption read
    misses, so the cold caller computes locally under the generation
    captured at entry. While that gated compute runs, a mutation
    deletes the key and nothing republishes; the compute then raises.
    The error must propagate unmasked, no release may be attempted for
    the untaken claim, nothing may be cached in either tier, and the
    next call recomputes and caches afresh. This is the empty-token
    twin of the granted compute-error cell above: unlike the granted
    path there is no ``finally`` release to run.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_empty_midcompute_error_norepublish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:99")
    claim_key = decorators._cross_worker_claim_key(key)

    async def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_acquire)

    task = asyncio.create_task(load("user:99"))
    await wait_until_async(
        lambda: started.is_set(), message="cold empty-token compute never started"
    )

    # Mutation lands mid-compute; nothing republishes afterwards. The
    # compute then raises.
    invalidated.append(operations.cache_delete(key))
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    assert invalidated == [True]
    assert calls == ["user:99"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "failed cold empty compute re-wrote shared"
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches.
    assert await load("user:99") == {"v": 2, "key": "user:99"}
    assert calls == ["user:99", "user:99"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:99"}
    assert backend.store[key] == {"v": 2, "key": "user:99"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_empty_token_compute_error_fenced_by_mid_compute_invalidation(
    monkeypatch,
):
    """Sync twin: empty-token compute raising after mid-compute invalidation alone."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_empty_midcompute_error_norepublish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:100")
    claim_key = decorators._cross_worker_claim_key(key)

    def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:100")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold empty-token compute never started"

    # Mutation lands mid-compute; nothing republishes afterwards. The
    # compute then raises.
    invalidated.append(operations.cache_delete(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold empty-token compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold empty-token compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    assert invalidated == [True]
    assert calls == ["user:100"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed sync cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "failed sync cold empty compute re-wrote shared"
    assert backend.set_calls == []

    assert load("user:100") == {"v": 2, "key": "user:100"}
    assert calls == ["user:100", "user:100"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:100"}
    assert backend.store[key] == {"v": 2, "key": "user:100"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_clean_acquire_raise_compute_error_fenced_by_mid_compute_invalidation(
    monkeypatch,
):
    """Cold clean raising acquire: its compute raises after mid-compute invalidation alone.

    The claim backend raises immediately -- no queued publication or
    invalidation has happened -- and the adoption read misses, so the
    cold caller computes locally under the generation captured at
    entry. While that gated compute runs, a mutation deletes the key
    and nothing republishes; the compute then raises. The error must
    propagate unmasked, no release may be attempted for the untaken
    claim, nothing may be cached in either tier, and the next call
    recomputes and caches afresh. This is the compute-error twin of
    the clean acquire-raise invalidation-alone return cell above.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_acq_raise_midcompute_error_norepublish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:101")
    claim_key = decorators._cross_worker_claim_key(key)

    async def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "aacquire_lock", raising_acquire)

    task = asyncio.create_task(load("user:101"))
    await wait_until_async(
        lambda: started.is_set(),
        message="cold clean acquire-raise compute never started",
    )

    # Mutation lands mid-compute; nothing republishes afterwards. The
    # compute then raises.
    invalidated.append(operations.cache_delete(key))
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    assert invalidated == [True]
    assert calls == ["user:101"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed cold clean acquire-raise compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "failed cold clean acquire-raise compute re-wrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches.
    assert await load("user:101") == {"v": 2, "key": "user:101"}
    assert calls == ["user:101", "user:101"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:101"}
    assert backend.store[key] == {"v": 2, "key": "user:101"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_clean_acquire_raise_compute_error_fenced_by_mid_compute_invalidation(
    monkeypatch,
):
    """Sync twin: clean raising acquire whose compute raises mid-invalidation alone."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_acq_raise_midcompute_error_norepublish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:102")
    claim_key = decorators._cross_worker_claim_key(key)

    def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", raising_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:102")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), (
        "sync cold clean acquire-raise compute never started"
    )

    # Mutation lands mid-compute; nothing republishes afterwards. The
    # compute then raises.
    invalidated.append(operations.cache_delete(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold clean acquire-raise compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold clean acquire-raise compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    assert invalidated == [True]
    assert calls == ["user:102"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "failed sync cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "failed sync cold clean acquire-raise compute re-wrote shared"
    )
    assert backend.set_calls == []

    assert load("user:102") == {"v": 2, "key": "user:102"}
    assert calls == ["user:102", "user:102"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:102"}
    assert backend.store[key] == {"v": 2, "key": "user:102"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_granted_compute_error_with_raising_release(
    monkeypatch,
):
    """Cold granted compute raises mid-invalidation and its release raises too.

    The claim is granted cleanly and the cold caller is inside its
    gated foreground compute when a mutation deletes the key; the
    compute then raises and the ``finally`` release backend raises on
    top of it. The compute error must still propagate unmasked (the
    release failure is swallowed, not substituted for it), the release
    must have been attempted with the granted token -- so the claim
    visibly stays held by that token -- nothing may be cached, and the
    next call re-acquires, recomputes, caches afresh, and releases its
    new token cleanly.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_midcompute_error_release_raise",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:103")
    claim_key = decorators._cross_worker_claim_key(key)

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:103"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Mutation lands mid-compute; the compute then raises and the
    # finally release backend raises behind it.
    invalidated.append(operations.cache_delete(key))
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    assert invalidated == [True]
    assert calls == ["user:103"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "failed cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "failed cold granted compute re-wrote shared"
    assert backend.set_calls == []

    # With releases working again, the next call recomputes, caches, and
    # releases its own (new) token; the leaked first claim is superseded.
    backend.fail_release_async = False
    assert await load("user:103") == {"v": 2, "key": "user:103"}
    assert calls == ["user:103", "user:103"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.issued_tokens[-1] != first_token
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:103"}
    assert backend.store[key] == {"v": 2, "key": "user:103"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_granted_compute_error_with_raising_release(monkeypatch):
    """Sync twin: granted compute error whose release raises must not mask it."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_midcompute_error_release_raise",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:104")
    claim_key = decorators._cross_worker_claim_key(key)

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:104")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Mutation lands mid-compute; the compute then raises and the
    # finally release backend raises behind it.
    invalidated.append(operations.cache_delete(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed", (
        "raising release masked the compute error"
    )
    assert invalidated == [True]
    assert calls == ["user:104"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "failed sync cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "failed sync cold granted compute re-wrote shared"
    assert backend.set_calls == []

    backend.fail_release_sync = False
    assert load("user:104") == {"v": 2, "key": "user:104"}
    assert calls == ["user:104", "user:104"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.issued_tokens[-1] != first_token
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:104"}
    assert backend.store[key] == {"v": 2, "key": "user:104"}
    assert backend.set_calls == [(key, 60)]


# ---------------------------------------------------------------------------
# Clean cold compute-error republication completion: empty-token and
# cleanly raising-acquire computes raising after a mid-compute
# invalidation + republication, and a granted compute raising after
# that republication while its finally release backend also raises
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_cold_empty_token_compute_error_fenced_by_mid_compute_republication(
    monkeypatch,
):
    """Cold empty-token compute raises after mid-compute invalidation + republication.

    The claim is answered with an empty token and the adoption read
    misses, so the cold caller computes locally under the generation
    captured at entry. While that gated compute runs, a mutation
    deletes the key and a sibling republishes a new value; the compute
    then raises instead of returning. The error must propagate
    unmasked, no release may be attempted for the untaken claim, the
    failed compute must not clobber the republished shared copy or
    install L1, and the next call adopts the republication without
    recomputing. This is the republication twin of the empty-token
    compute-error invalidation-alone cell above.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_empty_midcompute_error_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:105")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:105"}

    async def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_acquire)

    task = asyncio.create_task(load("user:105"))
    await wait_until_async(
        lambda: started.is_set(), message="cold empty-token compute never started"
    )

    # Mutation + post-mutation republication land mid-compute; the
    # compute then raises.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    assert invalidated == [True]
    assert calls == ["user:105"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed cold empty compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert await load("user:105") == republished
    assert calls == ["user:105"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


def test_sync_cold_empty_token_compute_error_fenced_by_mid_compute_republication(
    monkeypatch,
):
    """Sync twin: empty-token compute raising after invalidation + republication."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_empty_midcompute_error_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:106")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:106"}

    def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:106")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold empty-token compute never started"

    # Mutation + post-mutation republication land mid-compute; the
    # compute then raises.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold empty-token compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold empty-token compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    assert invalidated == [True]
    assert calls == ["user:106"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed sync cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed sync cold empty compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert load("user:106") == republished
    assert calls == ["user:106"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


@pytest.mark.asyncio
async def test_async_cold_clean_acquire_raise_compute_error_fenced_by_mid_compute_republication(
    monkeypatch,
):
    """Cold clean raising acquire: its compute raises after invalidation + republication.

    The claim backend raises immediately -- no queued publication or
    invalidation has happened -- and the adoption read misses, so the
    cold caller computes locally under the generation captured at
    entry. While that gated compute runs, a mutation deletes the key
    and a sibling republishes a new value; the compute then raises
    instead of returning. The error must propagate unmasked, no
    release may be attempted for the untaken claim, the failed compute
    must not clobber the republished shared copy or install L1, and
    the next call adopts the republication without recomputing. This
    is the republication twin of the clean acquire-raise
    compute-error invalidation-alone cell above.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_acq_raise_midcompute_error_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:107")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:107"}

    async def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "aacquire_lock", raising_acquire)

    task = asyncio.create_task(load("user:107"))
    await wait_until_async(
        lambda: started.is_set(),
        message="cold clean acquire-raise compute never started",
    )

    # Mutation + post-mutation republication land mid-compute; the
    # compute then raises.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    assert invalidated == [True]
    assert calls == ["user:107"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed cold clean acquire-raise compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed cold clean acquire-raise compute clobbered the republished copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert await load("user:107") == republished
    assert calls == ["user:107"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


def test_sync_cold_clean_acquire_raise_compute_error_fenced_by_mid_compute_republication(
    monkeypatch,
):
    """Sync twin: clean raising acquire whose compute raises after republication."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_acq_raise_midcompute_error_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:108")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:108"}

    def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", raising_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:108")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), (
        "sync cold clean acquire-raise compute never started"
    )

    # Mutation + post-mutation republication land mid-compute; the
    # compute then raises.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold clean acquire-raise compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold clean acquire-raise compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    assert invalidated == [True]
    assert calls == ["user:108"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "failed sync cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed sync cold clean acquire-raise compute clobbered the republished copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert load("user:108") == republished
    assert calls == ["user:108"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


@pytest.mark.asyncio
async def test_async_cold_granted_compute_error_with_raising_release_fenced_by_republication(
    monkeypatch,
):
    """Cold granted compute raises after republication and its release raises too.

    The claim is granted cleanly and the cold caller is inside its
    gated foreground compute when a mutation deletes the key and a
    sibling republishes a new value; the compute then raises and the
    ``finally`` release backend raises on top of it. The compute error
    must still propagate unmasked (the release failure is swallowed,
    not substituted for it), the release must have been attempted with
    the granted token -- so the claim visibly stays held by that token
    -- the failed compute must not clobber the republished shared copy
    or install L1, and the next call adopts the republication from
    the shared read without acquiring or releasing, leaving the
    leaked claim untouched. This combines the granted
    compute-error republication cell with the raising-release cell
    above, neither of which covers the other's race.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_midcompute_error_relraise_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:109")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:109"}

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:109"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Mutation + post-mutation republication land mid-compute; the
    # compute then raises and the finally release backend raises
    # behind it.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    assert invalidated == [True]
    assert calls == ["user:109"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "failed cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication on its shared read, before
    # any claim is taken, so it neither recomputes nor releases -- the
    # still-raising release backend is never invoked a second time and
    # the leaked first claim stays held.
    assert await load("user:109") == republished
    assert calls == ["user:109"], "recovery call recomputed instead of adopting shared"
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


def test_sync_cold_granted_compute_error_with_raising_release_fenced_by_republication(
    monkeypatch,
):
    """Sync twin: granted compute error after republication, release also raises."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_midcompute_error_relraise_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:110")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:110"}

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:110")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Mutation + post-mutation republication land mid-compute; the
    # compute then raises and the finally release backend raises
    # behind it.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed", (
        "raising release masked the compute error"
    )
    assert invalidated == [True]
    assert calls == ["user:110"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "failed sync cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed sync cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication on its shared read, before
    # any claim is taken, so it neither recomputes nor releases -- the
    # still-raising release backend is never invoked a second time and
    # the leaked first claim stays held.
    assert load("user:110") == republished
    assert calls == ["user:110"], "recovery call recomputed instead of adopting shared"
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


# ---------------------------------------------------------------------------
# Cold mid-compute invalidation via the pattern API: exact-key pattern
# fencing a granted compute that returns, wildcard pattern fencing an
# empty-token compute that returns, and wildcard pattern fencing a
# cleanly raising-acquire compute that raises. The pattern cells above
# race the queued wait; these race a running cold foreground compute.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_cold_granted_compute_fenced_by_mid_compute_exact_pattern_invalidation(
    monkeypatch,
):
    """Cold granted compute fenced by an exact-key pattern invalidation mid-compute.

    The claim is granted cleanly and the adoption read misses, so the
    cold caller is inside its gated foreground compute (under the
    generation captured at entry) when a namespace mutation
    invalidates the exact key through ``invalidate_pattern`` -- the
    direct-DEL pattern path, not ``cache_delete`` -- and nothing
    republishes. The caller still receives its computed value, but
    the fenced store must leave both tiers empty, the granted claim
    must be released with its own token, and the next call recomputes
    and caches afresh. This is the pattern-API twin of the granted
    mid-compute invalidation-alone cell above.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_midcompute_pattern_exact",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:111")
    claim_key = decorators._cross_worker_claim_key(key)

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:111"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API; nothing republishes afterwards.
    invalidated.append(operations.invalidate_pattern(key))
    gate.set()

    assert await task == {"v": 1, "key": "user:111"}
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:111"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {}, "pattern-fenced cold granted compute leaked its claim"
    assert key not in _mem_cache, "pattern-fenced cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced cold granted compute re-wrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches.
    assert await load("user:111") == {"v": 2, "key": "user:111"}
    assert calls == ["user:111", "user:111"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:111"}
    assert backend.store[key] == {"v": 2, "key": "user:111"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_granted_compute_fenced_by_mid_compute_exact_pattern_invalidation(
    monkeypatch,
):
    """Sync twin: exact-key pattern mid-compute fences a granted cold compute."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_midcompute_pattern_exact",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:112")
    claim_key = decorators._cross_worker_claim_key(key)

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:112")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API; nothing republishes afterwards.
    invalidated.append(operations.invalidate_pattern(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "error" not in outcome, (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:112"}
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:112"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {}, (
        "pattern-fenced sync cold granted compute leaked its claim"
    )
    assert key not in _mem_cache, (
        "pattern-fenced sync cold granted compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced sync cold granted compute re-wrote shared"
    )
    assert backend.set_calls == []

    assert load("user:112") == {"v": 2, "key": "user:112"}
    assert calls == ["user:112", "user:112"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:112"}
    assert backend.store[key] == {"v": 2, "key": "user:112"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_empty_token_compute_fenced_by_mid_compute_wildcard_pattern_invalidation(
    monkeypatch,
):
    """Cold empty-token compute fenced by a wildcard pattern invalidation mid-compute.

    The claim is answered with an empty token and the adoption read
    misses, so the cold caller is inside its gated foreground
    fallback compute (under the generation captured at entry) when a
    namespace mutation invalidates ``<prefix>:*`` through
    ``invalidate_pattern`` -- the KEYS-scan pattern path, not
    ``cache_delete`` -- and nothing republishes. The caller still
    receives its computed value, but the fenced store must leave both
    tiers empty and no claim may be released: the release backend is
    armed to raise, so any release attempt for the untaken claim
    would be both recorded and observable. The next call recomputes
    and caches afresh. This is the wildcard-pattern twin of the
    empty-token mid-compute invalidation-alone cell above.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_empty_midcompute_pattern_wildcard",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:113")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"

    async def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_acquire)

    task = asyncio.create_task(load("user:113"))
    await wait_until_async(
        lambda: started.is_set(), message="cold empty-token compute never started"
    )

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API; nothing republishes afterwards.
    invalidated.append(operations.invalidate_pattern(pattern))
    gate.set()

    assert await task == {"v": 1, "key": "user:113"}
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:113"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "pattern-fenced cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "pattern-fenced cold empty compute re-wrote shared"
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches,
    # still without releasing the untaken claim.
    assert await load("user:113") == {"v": 2, "key": "user:113"}
    assert calls == ["user:113", "user:113"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:113"}
    assert backend.store[key] == {"v": 2, "key": "user:113"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_empty_token_compute_fenced_by_mid_compute_wildcard_pattern_invalidation(
    monkeypatch,
):
    """Sync twin: wildcard pattern mid-compute fences an empty-token cold compute."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_empty_midcompute_pattern_wildcard",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:114")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"

    def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:114")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold empty-token compute never started"

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API; nothing republishes afterwards.
    invalidated.append(operations.invalidate_pattern(pattern))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold empty-token compute never finished"
    assert "error" not in outcome, (
        f"sync cold empty-token compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:114"}
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:114"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "pattern-fenced sync cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced sync cold empty compute re-wrote shared"
    )
    assert backend.set_calls == []

    assert load("user:114") == {"v": 2, "key": "user:114"}
    assert calls == ["user:114", "user:114"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:114"}
    assert backend.store[key] == {"v": 2, "key": "user:114"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_clean_acquire_raise_compute_error_fenced_by_mid_compute_wildcard_pattern_invalidation(
    monkeypatch,
):
    """Cold clean raising acquire: compute raises after a wildcard pattern invalidation.

    The claim backend raises immediately -- no queued publication or
    invalidation has happened -- and the adoption read misses, so the
    cold caller computes locally under the generation captured at
    entry. While that gated compute runs, a namespace mutation
    invalidates ``<prefix>:*`` through ``invalidate_pattern`` and
    nothing republishes; the compute then raises instead of
    returning. The error must propagate unmasked, no release may be
    attempted for the untaken claim (the release backend is armed to
    raise, so any attempt would be recorded), nothing may be cached
    in either tier, and the next call recomputes and caches afresh.
    This is the wildcard-pattern twin of the clean acquire-raise
    compute-error invalidation-alone cell above.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_acq_raise_midcompute_error_pattern_wildcard",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:115")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"

    async def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "aacquire_lock", raising_acquire)

    task = asyncio.create_task(load("user:115"))
    await wait_until_async(
        lambda: started.is_set(),
        message="cold clean acquire-raise compute never started",
    )

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API; nothing republishes afterwards. The compute then raises.
    invalidated.append(operations.invalidate_pattern(pattern))
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:115"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "pattern-fenced cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced cold clean acquire-raise compute re-wrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches,
    # still without releasing the untaken claim.
    assert await load("user:115") == {"v": 2, "key": "user:115"}
    assert calls == ["user:115", "user:115"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:115"}
    assert backend.store[key] == {"v": 2, "key": "user:115"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_clean_acquire_raise_compute_error_fenced_by_mid_compute_wildcard_pattern_invalidation(
    monkeypatch,
):
    """Sync twin: clean raising acquire, compute raises after wildcard pattern."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_acq_raise_midcompute_error_pattern_wildcard",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:116")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"

    def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", raising_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:116")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), (
        "sync cold clean acquire-raise compute never started"
    )

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API; nothing republishes afterwards. The compute then raises.
    invalidated.append(operations.invalidate_pattern(pattern))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold clean acquire-raise compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold clean acquire-raise compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:116"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "pattern-fenced sync cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced sync cold clean acquire-raise compute re-wrote shared"
    )
    assert backend.set_calls == []

    assert load("user:116") == {"v": 2, "key": "user:116"}
    assert calls == ["user:116", "user:116"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:116"}
    assert backend.store[key] == {"v": 2, "key": "user:116"}
    assert backend.set_calls == [(key, 60)]


# ---------------------------------------------------------------------------
# Granted raising-release quadrant completion and no-invalidation
# compute-error baselines: a granted compute that returns after a
# mid-compute invalidation + republication while its finally release
# backend raises, a granted compute raising with no mid-compute
# invalidation while its release backend also raises, and the
# empty-token / cleanly raising-acquire computes raising with no
# mid-compute invalidation at all
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_cold_granted_compute_fenced_by_mid_compute_republication_with_raising_release(
    monkeypatch,
):
    """Cold granted compute returns after republication; its release raises.

    The claim is granted cleanly and the cold caller is inside its
    gated foreground compute when a mutation deletes the key and a
    sibling republishes a new value; the ``finally`` release backend
    then raises. The caller must still receive its computed value
    (the release failure is swallowed), the fenced store must not
    clobber the republished shared copy or install L1, and the
    release must have been attempted with the granted token -- so
    the claim visibly stays held by that token. The next call adopts
    the republication on its shared read without acquiring or
    releasing, leaving the leaked claim untouched. This completes
    the granted raising-release quadrant: the invalidation-alone
    success and compute-error cells and the republication
    compute-error cell above already cover the other three corners.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_midcompute_republish_relraise",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:121")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:121"}

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:121"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Mutation + post-mutation republication land mid-compute; the
    # finally release backend then raises behind the returned value.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()

    assert await task == {"v": 1, "key": "user:121"}
    assert invalidated == [True]
    assert calls == ["user:121"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "fenced cold granted compute did not attempt its token-guarded release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "fenced cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication on its shared read, before
    # any claim is taken, so it neither recomputes nor releases -- the
    # still-raising release backend is never invoked a second time and
    # the leaked first claim stays held.
    assert await load("user:121") == republished
    assert calls == ["user:121"], "recovery call recomputed instead of adopting shared"
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


def test_sync_cold_granted_compute_fenced_by_mid_compute_republication_with_raising_release(
    monkeypatch,
):
    """Sync twin: granted compute returns after republication, release raises."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_midcompute_republish_relraise",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:122")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:122"}

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:122")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Mutation + post-mutation republication land mid-compute; the
    # finally release backend then raises behind the returned value.
    invalidated.append(operations.cache_delete(key))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "error" not in outcome, (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:122"}
    assert invalidated == [True]
    assert calls == ["user:122"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "fenced sync cold granted compute did not attempt its release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "fenced sync cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "fenced sync cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication on its shared read, before
    # any claim is taken, so it neither recomputes nor releases -- the
    # still-raising release backend is never invoked a second time and
    # the leaked first claim stays held.
    assert load("user:122") == republished
    assert calls == ["user:122"], "recovery call recomputed instead of adopting shared"
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


@pytest.mark.asyncio
async def test_async_cold_granted_compute_error_with_raising_release_without_mid_compute_invalidation(
    monkeypatch,
):
    """Cold granted compute raises with no invalidation; its release raises.

    The claim is granted cleanly and the cold caller is inside its
    gated foreground compute when the compute simply raises -- no
    mutation deletes the key and nothing republishes, so the store
    is skipped because the compute failed, not because generation
    fencing discarded it -- and the ``finally`` release backend
    raises on top of it. The compute error must still propagate
    unmasked, the release must have been attempted with the granted
    token -- so the claim visibly stays held by that token --
    nothing may be cached, and the next call re-acquires,
    recomputes, caches afresh, and releases its new token cleanly.
    This is the unfenced twin of the granted compute-error
    raising-release cell above, whose caller is mid-invalidation;
    neither covers the other's path through the failed store.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_midcompute_error_relraise_no_invalidate",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:123")
    claim_key = decorators._cross_worker_claim_key(key)

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:123"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # No mutation lands mid-compute; the compute then raises and the
    # finally release backend raises behind it.
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    assert calls == ["user:123"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "failed cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "failed cold granted compute re-wrote shared"
    assert backend.set_calls == []

    # With releases working again, the next call recomputes, caches, and
    # releases its own (new) token; the leaked first claim is superseded.
    backend.fail_release_async = False
    assert await load("user:123") == {"v": 2, "key": "user:123"}
    assert calls == ["user:123", "user:123"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.issued_tokens[-1] != first_token
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:123"}
    assert backend.store[key] == {"v": 2, "key": "user:123"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_granted_compute_error_with_raising_release_without_mid_compute_invalidation(
    monkeypatch,
):
    """Sync twin: granted compute error, no invalidation, release raises."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_midcompute_error_relraise_no_invalidate",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:124")
    claim_key = decorators._cross_worker_claim_key(key)

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:124")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # No mutation lands mid-compute; the compute then raises and the
    # finally release backend raises behind it.
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed", (
        "raising release masked the compute error"
    )
    assert calls == ["user:124"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "failed sync cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "failed sync cold granted compute re-wrote shared"
    assert backend.set_calls == []

    backend.fail_release_sync = False
    assert load("user:124") == {"v": 2, "key": "user:124"}
    assert calls == ["user:124", "user:124"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.issued_tokens[-1] != first_token
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:124"}
    assert backend.store[key] == {"v": 2, "key": "user:124"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_empty_token_compute_error_without_mid_compute_invalidation(
    monkeypatch,
):
    """Cold empty-token compute raises with no mid-compute invalidation.

    The claim is answered with an empty token and the adoption read
    misses, so the cold caller computes locally; no mutation deletes
    the key and nothing republishes while that gated compute runs,
    and the compute then raises instead of returning. The error
    must propagate unmasked, no release may be attempted for the
    untaken claim, nothing may be cached in either tier, and the
    next call recomputes and caches afresh. This is the unfenced
    twin of the empty-token compute-error invalidation-alone and
    republication cells above.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_empty_midcompute_error_no_invalidate",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:125")
    claim_key = decorators._cross_worker_claim_key(key)

    async def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_acquire)

    task = asyncio.create_task(load("user:125"))
    await wait_until_async(
        lambda: started.is_set(), message="cold empty-token compute never started"
    )

    # No mutation lands mid-compute; the compute then raises.
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    assert calls == ["user:125"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "failed cold empty compute re-wrote shared"
    assert backend.set_calls == []

    # The next call recomputes under the same generation and caches.
    assert await load("user:125") == {"v": 2, "key": "user:125"}
    assert calls == ["user:125", "user:125"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:125"}
    assert backend.store[key] == {"v": 2, "key": "user:125"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_empty_token_compute_error_without_mid_compute_invalidation(
    monkeypatch,
):
    """Sync twin: empty-token compute raising with no invalidation."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_empty_midcompute_error_no_invalidate",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:126")
    claim_key = decorators._cross_worker_claim_key(key)

    def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:126")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold empty-token compute never started"

    # No mutation lands mid-compute; the compute then raises.
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold empty-token compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold empty-token compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    assert calls == ["user:126"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed sync cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "failed sync cold empty compute re-wrote shared"
    assert backend.set_calls == []

    # The next call recomputes under the same generation and caches.
    assert load("user:126") == {"v": 2, "key": "user:126"}
    assert calls == ["user:126", "user:126"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:126"}
    assert backend.store[key] == {"v": 2, "key": "user:126"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_clean_acquire_raise_compute_error_without_mid_compute_invalidation(
    monkeypatch,
):
    """Cold clean raising acquire: compute raises with no invalidation.

    The claim backend raises immediately -- no queued publication or
    invalidation has happened -- and the adoption read misses, so
    the cold caller computes locally; no mutation deletes the key
    and nothing republishes while that gated compute runs, and the
    compute then raises instead of returning. The error must
    propagate unmasked, no release may be attempted for the untaken
    claim, nothing may be cached in either tier, and the next call
    recomputes and caches afresh. This is the unfenced twin of the
    clean acquire-raise compute-error invalidation-alone and
    republication cells above.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_acq_raise_midcompute_error_no_invalidate",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:127")
    claim_key = decorators._cross_worker_claim_key(key)

    async def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "aacquire_lock", raising_acquire)

    task = asyncio.create_task(load("user:127"))
    await wait_until_async(
        lambda: started.is_set(),
        message="cold clean acquire-raise compute never started",
    )

    # No mutation lands mid-compute; the compute then raises.
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    assert calls == ["user:127"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed cold clean acquire-raise compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "failed cold clean acquire-raise compute re-wrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the same generation and caches.
    assert await load("user:127") == {"v": 2, "key": "user:127"}
    assert calls == ["user:127", "user:127"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:127"}
    assert backend.store[key] == {"v": 2, "key": "user:127"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_clean_acquire_raise_compute_error_without_mid_compute_invalidation(
    monkeypatch,
):
    """Sync twin: clean raising acquire whose compute raises, no invalidation."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_acq_raise_midcompute_error_no_invalidate",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:128")
    claim_key = decorators._cross_worker_claim_key(key)

    def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", raising_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:128")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), (
        "sync cold clean acquire-raise compute never started"
    )

    # No mutation lands mid-compute; the compute then raises.
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold clean acquire-raise compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold clean acquire-raise compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    assert calls == ["user:128"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "failed sync cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "failed sync cold clean acquire-raise compute re-wrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the same generation and caches.
    assert load("user:128") == {"v": 2, "key": "user:128"}
    assert calls == ["user:128", "user:128"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:128"}
    assert backend.store[key] == {"v": 2, "key": "user:128"}
    assert backend.set_calls == [(key, 60)]


# ---------------------------------------------------------------------------
# Cold mid-compute pattern invalidation with the compute outcome swapped
# for each acquire outcome: a wildcard pattern fencing a granted cold
# compute that raises, an exact-key pattern fencing an empty-token cold
# compute that raises, and an exact-key pattern fencing a cleanly
# raising-acquire cold compute that returns. These are the orthogonal
# twins of the six pattern cells above (granted/returns, empty/returns,
# raising-acquire/raises); the direct-delete cells already cover these
# outcome pairings, but none of them race a running cold foreground
# compute against the pattern API.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_cold_granted_compute_error_fenced_by_mid_compute_wildcard_pattern_invalidation(
    monkeypatch,
):
    """Cold granted compute raises after a wildcard pattern invalidation.

    The claim is granted cleanly and the cold caller is inside its
    gated foreground compute (under the generation captured at entry)
    when a namespace mutation invalidates ``<prefix>:*`` through
    ``invalidate_pattern`` -- the KEYS-scan pattern path, not
    ``cache_delete`` -- and nothing republishes; the compute then
    raises instead of returning. The error must propagate unmasked,
    the granted claim must still be released with its own token from
    ``finally`` (the release must not be skipped just because the
    store was fenced/skipped), nothing may be cached in either tier,
    and the next call recomputes and caches afresh under the
    post-invalidation generation. This is the wildcard-pattern,
    compute-raises twin of the exact-pattern granted cell above.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_midcompute_error_pattern_wildcard",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:117")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:117"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API; nothing republishes afterwards. The compute then raises.
    invalidated.append(operations.invalidate_pattern(pattern))
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:117"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {}, "compute-error cold granted compute leaked its claim"
    assert key not in _mem_cache, "pattern-fenced cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced cold granted compute re-wrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches.
    assert await load("user:117") == {"v": 2, "key": "user:117"}
    assert calls == ["user:117", "user:117"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:117"}
    assert backend.store[key] == {"v": 2, "key": "user:117"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_granted_compute_error_fenced_by_mid_compute_wildcard_pattern_invalidation(
    monkeypatch,
):
    """Sync twin: wildcard pattern mid-compute fences a granted compute that raises."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_midcompute_error_pattern_wildcard",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:118")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:118")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API; nothing republishes afterwards. The compute then raises.
    invalidated.append(operations.invalidate_pattern(pattern))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:118"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {}, (
        "pattern-fenced sync cold granted compute leaked its claim"
    )
    assert key not in _mem_cache, (
        "pattern-fenced sync cold granted compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced sync cold granted compute re-wrote shared"
    )
    assert backend.set_calls == []

    assert load("user:118") == {"v": 2, "key": "user:118"}
    assert calls == ["user:118", "user:118"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:118"}
    assert backend.store[key] == {"v": 2, "key": "user:118"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_empty_token_compute_error_fenced_by_mid_compute_exact_pattern_invalidation(
    monkeypatch,
):
    """Cold empty-token compute raises after an exact pattern invalidation.

    The claim is answered with an empty token and the adoption read
    misses, so the cold caller is inside its gated foreground
    fallback compute (under the generation captured at entry) when a
    namespace mutation invalidates the exact key through
    ``invalidate_pattern`` -- the direct-DEL pattern path, not
    ``cache_delete`` -- and nothing republishes; the compute then
    raises instead of returning. The error must propagate unmasked,
    no release may be attempted for the untaken claim (the release
    backend is armed to raise, so any attempt would be recorded),
    nothing may be cached in either tier, and the next call
    recomputes and caches afresh under the post-invalidation
    generation. This is the exact-pattern, compute-raises twin of
    the wildcard-pattern empty-token cell above.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_empty_midcompute_error_pattern_exact",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:119")
    claim_key = decorators._cross_worker_claim_key(key)

    async def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_acquire)

    task = asyncio.create_task(load("user:119"))
    await wait_until_async(
        lambda: started.is_set(), message="cold empty-token compute never started"
    )

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API; nothing republishes afterwards. The compute then raises.
    invalidated.append(operations.invalidate_pattern(key))
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:119"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "pattern-fenced cold empty compute-error installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced cold empty compute-error re-wrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches,
    # still without releasing the untaken claim.
    assert await load("user:119") == {"v": 2, "key": "user:119"}
    assert calls == ["user:119", "user:119"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:119"}
    assert backend.store[key] == {"v": 2, "key": "user:119"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_empty_token_compute_error_fenced_by_mid_compute_exact_pattern_invalidation(
    monkeypatch,
):
    """Sync twin: exact pattern mid-compute fences an empty-token compute that raises."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_empty_midcompute_error_pattern_exact",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:120")
    claim_key = decorators._cross_worker_claim_key(key)

    def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:120")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold empty-token compute never started"

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API; nothing republishes afterwards. The compute then raises.
    invalidated.append(operations.invalidate_pattern(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold empty-token compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold empty-token compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:120"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "pattern-fenced sync cold empty compute-error installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced sync cold empty compute-error re-wrote shared"
    )
    assert backend.set_calls == []

    assert load("user:120") == {"v": 2, "key": "user:120"}
    assert calls == ["user:120", "user:120"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:120"}
    assert backend.store[key] == {"v": 2, "key": "user:120"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_clean_acquire_raise_compute_fenced_by_mid_compute_exact_pattern_invalidation(
    monkeypatch,
):
    """Cold clean raising acquire: compute returns after an exact pattern invalidation.

    The claim backend raises immediately -- no queued publication or
    invalidation has happened -- and the adoption read misses, so the
    cold caller computes locally under the generation captured at
    entry. While that gated compute runs, a namespace mutation
    invalidates the exact key through ``invalidate_pattern`` -- the
    direct-DEL pattern path, not ``cache_delete`` -- and nothing
    republishes; the compute then returns instead of raising. The
    caller still receives its computed value, but the fenced store
    must leave both tiers empty and no release may be attempted for
    the untaken claim (the release backend is armed to raise, so any
    attempt would be recorded), and the next call recomputes and
    caches afresh. This is the exact-pattern, compute-returns twin
    of the wildcard-pattern raising-acquire cell above.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_acq_raise_midcompute_pattern_exact",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:129")
    claim_key = decorators._cross_worker_claim_key(key)

    async def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "aacquire_lock", raising_acquire)

    task = asyncio.create_task(load("user:129"))
    await wait_until_async(
        lambda: started.is_set(),
        message="cold clean acquire-raise compute never started",
    )

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API; nothing republishes afterwards. The compute then returns.
    invalidated.append(operations.invalidate_pattern(key))
    gate.set()

    assert await task == {"v": 1, "key": "user:129"}
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:129"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "pattern-fenced cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced cold clean acquire-raise compute re-wrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches,
    # still without releasing the untaken claim.
    assert await load("user:129") == {"v": 2, "key": "user:129"}
    assert calls == ["user:129", "user:129"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:129"}
    assert backend.store[key] == {"v": 2, "key": "user:129"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_clean_acquire_raise_compute_fenced_by_mid_compute_exact_pattern_invalidation(
    monkeypatch,
):
    """Sync twin: clean raising acquire, compute returns after exact pattern."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_acq_raise_midcompute_pattern_exact",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:130")
    claim_key = decorators._cross_worker_claim_key(key)

    def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", raising_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:130")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), (
        "sync cold clean acquire-raise compute never started"
    )

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API; nothing republishes afterwards. The compute then returns.
    invalidated.append(operations.invalidate_pattern(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold clean acquire-raise compute never finished"
    assert "error" not in outcome, (
        f"sync cold clean acquire-raise compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:130"}
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:130"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "pattern-fenced sync cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced sync cold clean acquire-raise compute re-wrote shared"
    )
    assert backend.set_calls == []

    assert load("user:130") == {"v": 2, "key": "user:130"}
    assert calls == ["user:130", "user:130"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:130"}
    assert backend.store[key] == {"v": 2, "key": "user:130"}
    assert backend.set_calls == [(key, 60)]


# ---------------------------------------------------------------------------
# Cold pattern-flavor completion: the swapped-flavor twins of the six
# landed cold mid-compute pattern cells above. Each landed cell fences
# one pattern path (exact-key direct DEL or wildcard KEYS scan); these
# complete the exact/wildcard cross for every acquire outcome (granted,
# empty token, clean raising acquire) x compute outcome (returns,
# raises) cell, async and sync, so neither pattern path's generation
# fence is exercised by only one acquire/compute corner.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_cold_granted_compute_fenced_by_mid_compute_wildcard_pattern_invalidation(
    monkeypatch,
):
    """Cold granted compute fenced by a wildcard pattern invalidation mid-compute.

    The claim is granted cleanly and the adoption read misses, so the
    cold caller is inside its gated foreground compute (under the
    generation captured at entry) when a namespace mutation
    invalidates ``<prefix>:*`` through ``invalidate_pattern`` -- the
    KEYS-scan pattern path, not ``cache_delete`` -- and nothing
    republishes. The caller still receives its computed value, but
    the fenced store must leave both tiers empty, the granted claim
    must be released with its own token, and the next call recomputes
    and caches afresh. This is the wildcard-pattern twin of the
    exact-pattern granted cell above, completing that pair.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_midcompute_pattern_wildcard",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:131")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:131"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API; nothing republishes afterwards.
    invalidated.append(operations.invalidate_pattern(pattern))
    gate.set()

    assert await task == {"v": 1, "key": "user:131"}
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:131"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {}, "pattern-fenced cold granted compute leaked its claim"
    assert key not in _mem_cache, "pattern-fenced cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced cold granted compute re-wrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches.
    assert await load("user:131") == {"v": 2, "key": "user:131"}
    assert calls == ["user:131", "user:131"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:131"}
    assert backend.store[key] == {"v": 2, "key": "user:131"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_granted_compute_fenced_by_mid_compute_wildcard_pattern_invalidation(
    monkeypatch,
):
    """Sync twin: wildcard pattern mid-compute fences a granted cold compute."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_midcompute_pattern_wildcard",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:132")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:132")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API; nothing republishes afterwards.
    invalidated.append(operations.invalidate_pattern(pattern))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "error" not in outcome, (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:132"}
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:132"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {}, (
        "pattern-fenced sync cold granted compute leaked its claim"
    )
    assert key not in _mem_cache, (
        "pattern-fenced sync cold granted compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced sync cold granted compute re-wrote shared"
    )
    assert backend.set_calls == []

    assert load("user:132") == {"v": 2, "key": "user:132"}
    assert calls == ["user:132", "user:132"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:132"}
    assert backend.store[key] == {"v": 2, "key": "user:132"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_empty_token_compute_fenced_by_mid_compute_exact_pattern_invalidation(
    monkeypatch,
):
    """Cold empty-token compute fenced by an exact-key pattern invalidation mid-compute.

    The claim is answered with an empty token and the adoption read
    misses, so the cold caller is inside its gated foreground
    fallback compute (under the generation captured at entry) when a
    namespace mutation invalidates the exact key through
    ``invalidate_pattern`` -- the direct-DEL pattern path, not
    ``cache_delete`` -- and nothing republishes. The caller still
    receives its computed value, but the fenced store must leave both
    tiers empty and no claim may be released: the release backend is
    armed to raise, so any release attempt for the untaken claim
    would be both recorded and observable. The next call recomputes
    and caches afresh. This is the exact-pattern twin of the
    wildcard-pattern empty-token cell above, completing that pair.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_empty_midcompute_pattern_exact",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:133")
    claim_key = decorators._cross_worker_claim_key(key)

    async def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_acquire)

    task = asyncio.create_task(load("user:133"))
    await wait_until_async(
        lambda: started.is_set(), message="cold empty-token compute never started"
    )

    # Namespace mutation lands mid-compute via the exact pattern
    # API; nothing republishes afterwards.
    invalidated.append(operations.invalidate_pattern(key))
    gate.set()

    assert await task == {"v": 1, "key": "user:133"}
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:133"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "pattern-fenced cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, "pattern-fenced cold empty compute re-wrote shared"
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches,
    # still without releasing the untaken claim.
    assert await load("user:133") == {"v": 2, "key": "user:133"}
    assert calls == ["user:133", "user:133"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:133"}
    assert backend.store[key] == {"v": 2, "key": "user:133"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_empty_token_compute_fenced_by_mid_compute_exact_pattern_invalidation(
    monkeypatch,
):
    """Sync twin: exact pattern mid-compute fences an empty-token cold compute."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_empty_midcompute_pattern_exact",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:134")
    claim_key = decorators._cross_worker_claim_key(key)

    def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:134")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold empty-token compute never started"

    # Namespace mutation lands mid-compute via the exact pattern
    # API; nothing republishes afterwards.
    invalidated.append(operations.invalidate_pattern(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold empty-token compute never finished"
    assert "error" not in outcome, (
        f"sync cold empty-token compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:134"}
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:134"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "pattern-fenced sync cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced sync cold empty compute re-wrote shared"
    )
    assert backend.set_calls == []

    assert load("user:134") == {"v": 2, "key": "user:134"}
    assert calls == ["user:134", "user:134"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:134"}
    assert backend.store[key] == {"v": 2, "key": "user:134"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_clean_acquire_raise_compute_fenced_by_mid_compute_wildcard_pattern_invalidation(
    monkeypatch,
):
    """Cold clean raising acquire: compute returns after a wildcard pattern invalidation.

    The claim backend raises immediately -- no queued publication or
    invalidation has happened -- and the adoption read misses, so the
    cold caller computes locally under the generation captured at
    entry. While that gated compute runs, a namespace mutation
    invalidates ``<prefix>:*`` through ``invalidate_pattern`` -- the
    KEYS-scan pattern path, not ``cache_delete`` -- and nothing
    republishes; the compute then returns instead of raising. The
    caller still receives its computed value, but the fenced store
    must leave both tiers empty and no release may be attempted for
    the untaken claim (the release backend is armed to raise, so any
    attempt would be recorded), and the next call recomputes and
    caches afresh. This is the wildcard-pattern, compute-returns
    twin of the exact-pattern raising-acquire cell above.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_acq_raise_midcompute_pattern_wildcard",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:135")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"

    async def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "aacquire_lock", raising_acquire)

    task = asyncio.create_task(load("user:135"))
    await wait_until_async(
        lambda: started.is_set(),
        message="cold clean acquire-raise compute never started",
    )

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API; nothing republishes afterwards. The compute then returns.
    invalidated.append(operations.invalidate_pattern(pattern))
    gate.set()

    assert await task == {"v": 1, "key": "user:135"}
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:135"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "pattern-fenced cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced cold clean acquire-raise compute re-wrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches,
    # still without releasing the untaken claim.
    assert await load("user:135") == {"v": 2, "key": "user:135"}
    assert calls == ["user:135", "user:135"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:135"}
    assert backend.store[key] == {"v": 2, "key": "user:135"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_clean_acquire_raise_compute_fenced_by_mid_compute_wildcard_pattern_invalidation(
    monkeypatch,
):
    """Sync twin: clean raising acquire, compute returns after wildcard pattern."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_acq_raise_midcompute_pattern_wildcard",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:136")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"

    def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", raising_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:136")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), (
        "sync cold clean acquire-raise compute never started"
    )

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API; nothing republishes afterwards. The compute then returns.
    invalidated.append(operations.invalidate_pattern(pattern))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold clean acquire-raise compute never finished"
    assert "error" not in outcome, (
        f"sync cold clean acquire-raise compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:136"}
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:136"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "pattern-fenced sync cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced sync cold clean acquire-raise compute re-wrote shared"
    )
    assert backend.set_calls == []

    assert load("user:136") == {"v": 2, "key": "user:136"}
    assert calls == ["user:136", "user:136"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:136"}
    assert backend.store[key] == {"v": 2, "key": "user:136"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_granted_compute_error_fenced_by_mid_compute_exact_pattern_invalidation(
    monkeypatch,
):
    """Cold granted compute raises after an exact pattern invalidation.

    The claim is granted cleanly and the cold caller is inside its
    gated foreground compute (under the generation captured at entry)
    when a namespace mutation invalidates the exact key through
    ``invalidate_pattern`` -- the direct-DEL pattern path, not
    ``cache_delete`` -- and nothing republishes; the compute then
    raises instead of returning. The error must propagate unmasked,
    the granted claim must still be released with its own token from
    ``finally`` (the release must not be skipped just because the
    store was fenced/skipped), nothing may be cached in either tier,
    and the next call recomputes and caches afresh under the
    post-invalidation generation. This is the exact-pattern,
    compute-raises twin of the wildcard-pattern granted cell above,
    completing that pair.
    """
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_midcompute_error_pattern_exact",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:137")
    claim_key = decorators._cross_worker_claim_key(key)

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:137"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Namespace mutation lands mid-compute via the exact pattern
    # API; nothing republishes afterwards. The compute then raises.
    invalidated.append(operations.invalidate_pattern(key))
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:137"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {}, "compute-error cold granted compute leaked its claim"
    assert key not in _mem_cache, "pattern-fenced cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced cold granted compute re-wrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches.
    assert await load("user:137") == {"v": 2, "key": "user:137"}
    assert calls == ["user:137", "user:137"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:137"}
    assert backend.store[key] == {"v": 2, "key": "user:137"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_granted_compute_error_fenced_by_mid_compute_exact_pattern_invalidation(
    monkeypatch,
):
    """Sync twin: exact pattern mid-compute fences a granted compute that raises."""
    backend = _TokenGuardBackend()
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_midcompute_error_pattern_exact",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:138")
    claim_key = decorators._cross_worker_claim_key(key)

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:138")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Namespace mutation lands mid-compute via the exact pattern
    # API; nothing republishes afterwards. The compute then raises.
    invalidated.append(operations.invalidate_pattern(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:138"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {}, (
        "pattern-fenced sync cold granted compute leaked its claim"
    )
    assert key not in _mem_cache, (
        "pattern-fenced sync cold granted compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced sync cold granted compute re-wrote shared"
    )
    assert backend.set_calls == []

    assert load("user:138") == {"v": 2, "key": "user:138"}
    assert calls == ["user:138", "user:138"]
    assert backend.release_attempts == [
        (claim_key, first_token),
        (claim_key, backend.issued_tokens[-1]),
    ]
    assert backend.holders == {}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:138"}
    assert backend.store[key] == {"v": 2, "key": "user:138"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_empty_token_compute_error_fenced_by_mid_compute_wildcard_pattern_invalidation(
    monkeypatch,
):
    """Cold empty-token compute raises after a wildcard pattern invalidation.

    The claim is answered with an empty token and the adoption read
    misses, so the cold caller is inside its gated foreground
    fallback compute (under the generation captured at entry) when a
    namespace mutation invalidates ``<prefix>:*`` through
    ``invalidate_pattern`` -- the KEYS-scan pattern path, not
    ``cache_delete`` -- and nothing republishes; the compute then
    raises instead of returning. The error must propagate unmasked,
    no release may be attempted for the untaken claim (the release
    backend is armed to raise, so any attempt would be recorded),
    nothing may be cached in either tier, and the next call
    recomputes and caches afresh under the post-invalidation
    generation. This is the wildcard-pattern, compute-raises twin of
    the exact-pattern empty-token cell above, completing that pair.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_empty_midcompute_error_pattern_wildcard",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:139")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"

    async def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_acquire)

    task = asyncio.create_task(load("user:139"))
    await wait_until_async(
        lambda: started.is_set(), message="cold empty-token compute never started"
    )

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API; nothing republishes afterwards. The compute then raises.
    invalidated.append(operations.invalidate_pattern(pattern))
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:139"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "pattern-fenced cold empty compute-error installed L1"
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced cold empty compute-error re-wrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches,
    # still without releasing the untaken claim.
    assert await load("user:139") == {"v": 2, "key": "user:139"}
    assert calls == ["user:139", "user:139"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:139"}
    assert backend.store[key] == {"v": 2, "key": "user:139"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_empty_token_compute_error_fenced_by_mid_compute_wildcard_pattern_invalidation(
    monkeypatch,
):
    """Sync twin: wildcard pattern mid-compute fences an empty-token compute that raises."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_empty_midcompute_error_pattern_wildcard",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:140")
    claim_key = decorators._cross_worker_claim_key(key)
    pattern = f"{load.cache_key_prefix}:*"

    def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:140")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold empty-token compute never started"

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API; nothing republishes afterwards. The compute then raises.
    invalidated.append(operations.invalidate_pattern(pattern))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold empty-token compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold empty-token compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:140"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "pattern-fenced sync cold empty compute-error installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced sync cold empty compute-error re-wrote shared"
    )
    assert backend.set_calls == []

    assert load("user:140") == {"v": 2, "key": "user:140"}
    assert calls == ["user:140", "user:140"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:140"}
    assert backend.store[key] == {"v": 2, "key": "user:140"}
    assert backend.set_calls == [(key, 60)]


@pytest.mark.asyncio
async def test_async_cold_clean_acquire_raise_compute_error_fenced_by_mid_compute_exact_pattern_invalidation(
    monkeypatch,
):
    """Cold clean raising acquire: compute raises after an exact pattern invalidation.

    The claim backend raises immediately -- no queued publication or
    invalidation has happened -- and the adoption read misses, so the
    cold caller computes locally under the generation captured at
    entry. While that gated compute runs, a namespace mutation
    invalidates the exact key through ``invalidate_pattern`` -- the
    direct-DEL pattern path, not ``cache_delete`` -- and nothing
    republishes; the compute then raises instead of returning. The
    error must propagate unmasked, no release may be attempted for
    the untaken claim (the release backend is armed to raise, so any
    attempt would be recorded), nothing may be cached in either tier,
    and the next call recomputes and caches afresh. This is the
    exact-pattern, compute-raises twin of the wildcard-pattern
    raising-acquire cell above, completing that pair.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_acq_raise_midcompute_error_pattern_exact",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:141")
    claim_key = decorators._cross_worker_claim_key(key)

    async def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "aacquire_lock", raising_acquire)

    task = asyncio.create_task(load("user:141"))
    await wait_until_async(
        lambda: started.is_set(),
        message="cold clean acquire-raise compute never started",
    )

    # Namespace mutation lands mid-compute via the exact pattern
    # API; nothing republishes afterwards. The compute then raises.
    invalidated.append(operations.invalidate_pattern(key))
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:141"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "pattern-fenced cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced cold clean acquire-raise compute re-wrote shared"
    )
    assert backend.set_calls == []

    # The next call recomputes under the fresh generation and caches,
    # still without releasing the untaken claim.
    assert await load("user:141") == {"v": 2, "key": "user:141"}
    assert calls == ["user:141", "user:141"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:141"}
    assert backend.store[key] == {"v": 2, "key": "user:141"}
    assert backend.set_calls == [(key, 60)]


def test_sync_cold_clean_acquire_raise_compute_error_fenced_by_mid_compute_exact_pattern_invalidation(
    monkeypatch,
):
    """Sync twin: clean raising acquire, compute raises after exact pattern."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_acq_raise_midcompute_error_pattern_exact",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:142")
    claim_key = decorators._cross_worker_claim_key(key)

    def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", raising_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:142")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), (
        "sync cold clean acquire-raise compute never started"
    )

    # Namespace mutation lands mid-compute via the exact pattern
    # API; nothing republishes afterwards. The compute then raises.
    invalidated.append(operations.invalidate_pattern(key))
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold clean acquire-raise compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold clean acquire-raise compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:142"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "pattern-fenced sync cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert key not in backend.store, (
        "pattern-fenced sync cold clean acquire-raise compute re-wrote shared"
    )
    assert backend.set_calls == []

    assert load("user:142") == {"v": 2, "key": "user:142"}
    assert calls == ["user:142", "user:142"]
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert _mem_cache[key][1] == {"v": 2, "key": "user:142"}
    assert backend.store[key] == {"v": 2, "key": "user:142"}
    assert backend.set_calls == [(key, 60)]


# ---------------------------------------------------------------------------
# Granted raising-release quadrant completion and no-invalidation
# compute-error baselines: a granted compute that returns after a
# mid-compute invalidation + republication while its finally release
# backend raises, a granted compute raising with no mid-compute
# invalidation while its release backend also raises, and the
# empty-token / cleanly raising-acquire computes raising with no
# mid-compute invalidation at all
# ---------------------------------------------------------------------------


# ---------------------------------------------------------------------------
# Cold mid-compute pattern invalidation + republication: a sibling
# republishes a new shared copy while a pattern-API invalidation lands
# during the gated foreground compute -- granted/empty-token/cleanly
# raising-acquire computes that raise (the untaken claims with no
# release attempted, the granted claim's release backend itself
# raising) and a granted compute that returns while its release
# backend raises. These are the pattern-API twins of the direct-delete
# republication cells above: in every case the caller still receives
# its computed value (or its unmasked compute error) while the fenced
# store preserves the republished copy, and the next call adopts that
# republication without recomputing.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_cold_granted_compute_error_with_raising_release_fenced_by_mid_compute_exact_pattern_republication(
    monkeypatch,
):
    """Cold granted compute raises after pattern invalidation+republication.

    The claim is granted cleanly and the cold caller is inside its gated
    foreground compute when a namespace mutation invalidates the exact
    key through ``invalidate_pattern`` -- the direct-DEL pattern path,
    not ``cache_delete`` -- and a sibling republishes a new value; the
    compute then raises instead of returning.

    The compute error must still propagate unmasked (the release failure
    is swallowed, not substituted for it), the release must have been
    attempted with the granted token -- so the claim visibly stays held
    by that token -- the failed compute must not clobber the republished
    shared copy or install L1, and the next call adopts the
    republication from the shared read without acquiring or releasing,
    leaving the leaked claim untouched.

    This is the pattern-API twin of the corresponding direct-delete
    republication cell above, whose mutation lands via ``cache_delete``
    instead of ``invalidate_pattern``.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_error_relraise_pattern_exact_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:143")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:143"}

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:143"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API and a sibling republishes a new value; the compute then raises and
    # the finally release backend raises behind it.
    invalidated.append(operations.invalidate_pattern(key))
    backend.store[key] = republished
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:143"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "failed cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert await load("user:143") == republished
    assert calls == ["user:143"], "recovery call recomputed instead of adopting shared"
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


def test_sync_cold_granted_compute_error_with_raising_release_fenced_by_mid_compute_exact_pattern_republication(
    monkeypatch,
):
    """Sync twin: exact-key pattern + republication fences a granted
    cold compute that raises."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_error_relraise_pattern_exact_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:144")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:144"}

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:144")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API and a sibling republishes a new value; the compute then raises and
    # the finally release backend raises behind it.
    invalidated.append(operations.invalidate_pattern(key))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:144"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "failed sync cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed sync cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    assert load("user:144") == republished
    assert calls == ["user:144"], "recovery call recomputed instead of adopting shared"
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


@pytest.mark.asyncio
async def test_async_cold_empty_token_compute_error_fenced_by_mid_compute_wildcard_pattern_republication(
    monkeypatch,
):
    """Cold empty-token compute raises after pattern invalidation+republication.

    The claim is answered with an empty token and the adoption read
    misses, so the cold caller computes locally under the generation
    captured at entry. While that gated compute runs, a namespace
    mutation invalidates ``<prefix>:*`` through ``invalidate_pattern``
    -- the KEYS-scan pattern path, not ``cache_delete`` -- and a sibling
    republishes a new value; the compute then raises instead of
    returning.

    The error must propagate unmasked, no release may be attempted for
    the untaken claim (the release backend is armed to raise, so any
    attempt would be recorded), the failed compute must not clobber the
    republished shared copy or install L1, and the next call adopts the
    republication without recomputing.

    This is the pattern-API twin of the corresponding direct-delete
    republication cell above, whose mutation lands via ``cache_delete``
    instead of ``invalidate_pattern``.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_empty_midcompute_error_pattern_wildcard_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:145")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:145"}
    pattern = f"{load.cache_key_prefix}:*"

    async def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_acquire)

    task = asyncio.create_task(load("user:145"))
    await wait_until_async(
        lambda: started.is_set(), message="cold empty-token compute never started"
    )

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API and a sibling republishes a new value; the compute then raises.
    invalidated.append(operations.invalidate_pattern(pattern))
    backend.store[key] = republished
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:145"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed cold empty compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert await load("user:145") == republished
    assert calls == ["user:145"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


def test_sync_cold_empty_token_compute_error_fenced_by_mid_compute_wildcard_pattern_republication(
    monkeypatch,
):
    """Sync twin: wildcard pattern + republication fences an empty-token
    cold compute that raises."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_empty_midcompute_error_pattern_wildcard_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:146")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:146"}
    pattern = f"{load.cache_key_prefix}:*"

    def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:146")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold empty-token compute never started"

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API and a sibling republishes a new value; the compute then raises.
    invalidated.append(operations.invalidate_pattern(pattern))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold empty-token compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold empty-token compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:146"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed sync cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed sync cold empty compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    assert load("user:146") == republished
    assert calls == ["user:146"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


@pytest.mark.asyncio
async def test_async_cold_clean_acquire_raise_compute_error_fenced_by_mid_compute_exact_pattern_republication(
    monkeypatch,
):
    """Cold clean acquire-raise compute raises after pattern invalidation+republication.

    The claim backend raises immediately -- no queued publication or
    invalidation has happened -- and the adoption read misses, so the
    cold caller computes locally under the generation captured at entry.
    While that gated compute runs, a namespace mutation invalidates the
    exact key through ``invalidate_pattern`` -- the direct-DEL pattern
    path, not ``cache_delete`` -- and a sibling republishes a new value;
    the compute then raises instead of returning.

    The error must propagate unmasked, no release may be attempted for
    the untaken claim (the release backend is armed to raise, so any
    attempt would be recorded), the failed compute must not clobber the
    republished shared copy or install L1, and the next call adopts the
    republication without recomputing.

    This is the pattern-API twin of the corresponding direct-delete
    republication cell above, whose mutation lands via ``cache_delete``
    instead of ``invalidate_pattern``.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_acq_raise_midcompute_error_pattern_exact_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:147")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:147"}

    async def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "aacquire_lock", raising_acquire)

    task = asyncio.create_task(load("user:147"))
    await wait_until_async(
        lambda: started.is_set(),
        message="cold clean acquire-raise compute never started",
    )

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API and a sibling republishes a new value; the compute then raises.
    invalidated.append(operations.invalidate_pattern(key))
    backend.store[key] = republished
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:147"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed cold clean acquire-raise compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed cold clean acquire-raise compute clobbered the republished copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert await load("user:147") == republished
    assert calls == ["user:147"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


def test_sync_cold_clean_acquire_raise_compute_error_fenced_by_mid_compute_exact_pattern_republication(
    monkeypatch,
):
    """Sync twin: exact-key pattern + republication fences a clean acquire-raise
    cold compute that raises."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_acq_raise_midcompute_error_pattern_exact_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:148")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:148"}

    def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", raising_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:148")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), (
        "sync cold clean acquire-raise compute never started"
    )

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API and a sibling republishes a new value; the compute then raises.
    invalidated.append(operations.invalidate_pattern(key))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold clean acquire-raise compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold clean acquire-raise compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:148"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "failed sync cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed sync cold clean acquire-raise compute clobbered the republished copy"
    )
    assert backend.set_calls == []

    assert load("user:148") == republished
    assert calls == ["user:148"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


@pytest.mark.asyncio
async def test_async_cold_granted_compute_fenced_by_mid_compute_wildcard_pattern_republication_with_raising_release(
    monkeypatch,
):
    """Cold granted compute returns after pattern invalidation+republication.

    The claim is granted cleanly and the cold caller is inside its gated
    foreground compute when a namespace mutation invalidates
    ``<prefix>:*`` through ``invalidate_pattern`` -- the KEYS-scan
    pattern path, not ``cache_delete`` -- and a sibling republishes a
    new value.

    The caller still receives its computed value (the release failure is
    swallowed), the release must have been attempted with the granted
    token -- so the claim visibly stays held by that token -- the fenced
    store must not clobber the republished shared copy or install L1,
    and the next call adopts the republication from the shared read
    without acquiring or releasing, leaving the leaked claim untouched.

    This is the pattern-API twin of the corresponding direct-delete
    republication cell above, whose mutation lands via ``cache_delete``
    instead of ``invalidate_pattern``.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_pattern_wildcard_republish_relraise",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:149")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:149"}
    pattern = f"{load.cache_key_prefix}:*"

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:149"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API and a sibling republishes a new value; the finally release backend
    # then raises behind the returned value.
    invalidated.append(operations.invalidate_pattern(pattern))
    backend.store[key] = republished
    gate.set()

    assert await task == {"v": 1, "key": "user:149"}
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:149"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}, (
        "pattern-fenced cold granted compute leaked its claim"
    )
    assert key not in _mem_cache, "pattern-fenced cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "pattern-fenced cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert await load("user:149") == republished
    assert calls == ["user:149"], "recovery call recomputed instead of adopting shared"
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


def test_sync_cold_granted_compute_fenced_by_mid_compute_wildcard_pattern_republication_with_raising_release(
    monkeypatch,
):
    """Sync twin: wildcard pattern + republication fences a granted
    cold compute that returns."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_pattern_wildcard_republish_relraise",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:150")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:150"}
    pattern = f"{load.cache_key_prefix}:*"

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:150")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API and a sibling republishes a new value; the finally release backend
    # then raises behind the returned value.
    invalidated.append(operations.invalidate_pattern(pattern))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "error" not in outcome, (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:150"}
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:150"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}, (
        "pattern-fenced sync cold granted compute leaked its claim"
    )
    assert key not in _mem_cache, (
        "pattern-fenced sync cold granted compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "pattern-fenced sync cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    assert load("user:150") == republished
    assert calls == ["user:150"], "recovery call recomputed instead of adopting shared"
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


# ---------------------------------------------------------------------------
# Cold pattern-flavor completion for the pattern + republication row:
# the swapped-flavor twins of the four landed cells above. The landed
# row fences one pattern path per scenario (exact-key direct DEL or
# wildcard KEYS scan); these complete the exact/wildcard cross for
# that row -- granted compute-error with a raising release under a
# wildcard pattern, empty-token compute-error under an exact-key
# pattern, cleanly raising-acquire compute-error under a wildcard
# pattern, and granted returning compute with a raising release under
# an exact-key pattern -- async and sync, so neither pattern path's
# generation fence is exercised by only one acquire/compute corner of
# the republication row either.
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_cold_granted_compute_error_with_raising_release_fenced_by_mid_compute_wildcard_pattern_republication(
    monkeypatch,
):
    """Cold granted compute raises after pattern invalidation+republication.

    The claim is granted cleanly and the cold caller is inside its gated
    foreground compute when a namespace mutation invalidates ``<prefix>:*`` through ``invalidate_pattern`` -- the KEYS-scan pattern path,
    not ``cache_delete`` -- and a sibling republishes a new value; the
    compute then raises instead of returning.

    The compute error must still propagate unmasked (the release failure
    is swallowed, not substituted for it), the release must have been
    attempted with the granted token -- so the claim visibly stays held
    by that token -- the failed compute must not clobber the republished
    shared copy or install L1, and the next call adopts the
    republication from the shared read without acquiring or releasing,
    leaving the leaked claim untouched.

    This is the pattern-API twin of the corresponding direct-delete
    republication cell above, whose mutation lands via ``cache_delete``
    instead of ``invalidate_pattern``.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_error_relraise_pattern_wildcard_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:151")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:151"}
    pattern = f"{load.cache_key_prefix}:*"

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:151"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API and a sibling republishes a new value; the compute then raises and
    # the finally release backend raises behind it.
    invalidated.append(operations.invalidate_pattern(pattern))
    backend.store[key] = republished
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:151"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "failed cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert await load("user:151") == republished
    assert calls == ["user:151"], "recovery call recomputed instead of adopting shared"
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


def test_sync_cold_granted_compute_error_with_raising_release_fenced_by_mid_compute_wildcard_pattern_republication(
    monkeypatch,
):
    """Sync twin: wildcard pattern + republication fences a granted
    cold compute that raises."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_error_relraise_pattern_wildcard_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:152")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:152"}
    pattern = f"{load.cache_key_prefix}:*"

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:152")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API and a sibling republishes a new value; the compute then raises and
    # the finally release backend raises behind it.
    invalidated.append(operations.invalidate_pattern(pattern))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:152"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)], (
        "compute-error path skipped the finally release"
    )
    assert backend.holders == {claim_key: first_token}, (
        "raising release freed the claim it never reached the backend with"
    )
    assert key not in _mem_cache, "failed sync cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed sync cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    assert load("user:152") == republished
    assert calls == ["user:152"], "recovery call recomputed instead of adopting shared"
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


@pytest.mark.asyncio
async def test_async_cold_empty_token_compute_error_fenced_by_mid_compute_exact_pattern_republication(
    monkeypatch,
):
    """Cold empty-token compute raises after pattern invalidation+republication.

    The claim is answered with an empty token and the adoption read
    misses, so the cold caller computes locally under the generation
    captured at entry. While that gated compute runs, a namespace
    mutation invalidates the exact key through ``invalidate_pattern``
    -- the direct-DEL pattern path, not ``cache_delete`` -- and a sibling
    republishes a new value; the compute then raises instead of
    returning.

    The error must propagate unmasked, no release may be attempted for
    the untaken claim (the release backend is armed to raise, so any
    attempt would be recorded), the failed compute must not clobber the
    republished shared copy or install L1, and the next call adopts the
    republication without recomputing.

    This is the pattern-API twin of the corresponding direct-delete
    republication cell above, whose mutation lands via ``cache_delete``
    instead of ``invalidate_pattern``.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_empty_midcompute_error_pattern_exact_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:153")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:153"}

    async def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "aacquire_lock", empty_token_acquire)

    task = asyncio.create_task(load("user:153"))
    await wait_until_async(
        lambda: started.is_set(), message="cold empty-token compute never started"
    )

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API and a sibling republishes a new value; the compute then raises.
    invalidated.append(operations.invalidate_pattern(key))
    backend.store[key] = republished
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:153"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed cold empty compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert await load("user:153") == republished
    assert calls == ["user:153"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


def test_sync_cold_empty_token_compute_error_fenced_by_mid_compute_exact_pattern_republication(
    monkeypatch,
):
    """Sync twin: exact-key pattern + republication fences an empty-token
    cold compute that raises."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_empty_midcompute_error_pattern_exact_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:154")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:154"}

    def empty_token_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        return ""

    monkeypatch.setattr(backend, "acquire_lock", empty_token_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:154")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold empty-token compute never started"

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API and a sibling republishes a new value; the compute then raises.
    invalidated.append(operations.invalidate_pattern(key))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold empty-token compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold empty-token compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:154"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed sync cold empty compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed sync cold empty compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    assert load("user:154") == republished
    assert calls == ["user:154"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


@pytest.mark.asyncio
async def test_async_cold_clean_acquire_raise_compute_error_fenced_by_mid_compute_wildcard_pattern_republication(
    monkeypatch,
):
    """Cold clean acquire-raise compute raises after pattern invalidation+republication.

    The claim backend raises immediately -- no queued publication or
    invalidation has happened -- and the adoption read misses, so the
    cold caller computes locally under the generation captured at entry.
    While that gated compute runs, a namespace mutation invalidates ``<prefix>:*`` through ``invalidate_pattern`` -- the KEYS-scan pattern
    path, not ``cache_delete`` -- and a sibling republishes a new value;
    the compute then raises instead of returning.

    The error must propagate unmasked, no release may be attempted for
    the untaken claim (the release backend is armed to raise, so any
    attempt would be recorded), the failed compute must not clobber the
    republished shared copy or install L1, and the next call adopts the
    republication without recomputing.

    This is the pattern-API twin of the corresponding direct-delete
    republication cell above, whose mutation lands via ``cache_delete``
    instead of ``invalidate_pattern``.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_acq_raise_midcompute_error_pattern_wildcard_republish",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:155")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:155"}
    pattern = f"{load.cache_key_prefix}:*"

    async def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "aacquire_lock", raising_acquire)

    task = asyncio.create_task(load("user:155"))
    await wait_until_async(
        lambda: started.is_set(),
        message="cold clean acquire-raise compute never started",
    )

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API and a sibling republishes a new value; the compute then raises.
    invalidated.append(operations.invalidate_pattern(pattern))
    backend.store[key] = republished
    gate.set()

    with pytest.raises(RuntimeError, match="cold compute failed"):
        await task
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:155"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, "failed cold clean acquire-raise compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed cold clean acquire-raise compute clobbered the republished copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert await load("user:155") == republished
    assert calls == ["user:155"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


def test_sync_cold_clean_acquire_raise_compute_error_fenced_by_mid_compute_wildcard_pattern_republication(
    monkeypatch,
):
    """Sync twin: wildcard pattern + republication fences a clean acquire-raise
    cold compute that raises."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_acq_raise_midcompute_error_pattern_wildcard_republish",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        if len(calls) == 1:
            raise RuntimeError("cold compute failed")
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:156")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:156"}
    pattern = f"{load.cache_key_prefix}:*"

    def raising_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.holders[claim_key] = "tok-sibling"
        raise RuntimeError("claim backend down")

    monkeypatch.setattr(backend, "acquire_lock", raising_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:156")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), (
        "sync cold clean acquire-raise compute never started"
    )

    # Namespace mutation lands mid-compute via the wildcard pattern
    # API and a sibling republishes a new value; the compute then raises.
    invalidated.append(operations.invalidate_pattern(pattern))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold clean acquire-raise compute never finished"
    assert "value" not in outcome
    assert isinstance(outcome.get("error"), RuntimeError), (
        f"sync cold clean acquire-raise compute raised {outcome.get('error')!r}"
    )
    assert str(outcome["error"]) == "cold compute failed"
    # The KEYS scan found no shared copy yet and no local copy existed;
    # the generation bump alone is what fences the compute.
    assert invalidated == [0]
    assert calls == ["user:156"]
    assert backend.release_attempts == [], "released an untaken claim"
    assert backend.holders == {claim_key: "tok-sibling"}
    assert key not in _mem_cache, (
        "failed sync cold clean acquire-raise compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "failed sync cold clean acquire-raise compute clobbered the republished copy"
    )
    assert backend.set_calls == []

    assert load("user:156") == republished
    assert calls == ["user:156"], "recovery call recomputed instead of adopting shared"
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
    assert backend.release_attempts == [], "released an untaken claim on recovery"
    assert backend.holders == {claim_key: "tok-sibling"}


@pytest.mark.asyncio
async def test_async_cold_granted_compute_fenced_by_mid_compute_exact_pattern_republication_with_raising_release(
    monkeypatch,
):
    """Cold granted compute returns after pattern invalidation+republication.

    The claim is granted cleanly and the cold caller is inside its gated
    foreground compute when a namespace mutation invalidates the exact key
    through ``invalidate_pattern`` -- the direct-DEL
    pattern path, not ``cache_delete`` -- and a sibling republishes a
    new value.

    The caller still receives its computed value (the release failure is
    swallowed), the release must have been attempted with the granted
    token -- so the claim visibly stays held by that token -- the fenced
    store must not clobber the republished shared copy or install L1,
    and the next call adopts the republication from the shared read
    without acquiring or releasing, leaving the leaked claim untouched.

    This is the pattern-API twin of the corresponding direct-delete
    republication cell above, whose mutation lands via ``cache_delete``
    instead of ``invalidate_pattern``.
    """
    backend = _TokenGuardBackend()
    backend.fail_release_async = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = asyncio.Event()
    gate = asyncio.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_cold_granted_pattern_exact_republish_relraise",
        cross_worker_flight=True,
    )
    async def load(key):
        calls.append(key)
        started.set()
        await gate.wait()
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:157")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:157"}

    async def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "aacquire_lock", granted_acquire)

    task = asyncio.create_task(load("user:157"))
    await wait_until_async(
        lambda: started.is_set(), message="cold granted compute never started"
    )

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API and a sibling republishes a new value; the finally release backend
    # then raises behind the returned value.
    invalidated.append(operations.invalidate_pattern(key))
    backend.store[key] = republished
    gate.set()

    assert await task == {"v": 1, "key": "user:157"}
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:157"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}, (
        "pattern-fenced cold granted compute leaked its claim"
    )
    assert key not in _mem_cache, "pattern-fenced cold granted compute installed L1"
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "pattern-fenced cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    # The next call adopts the republication without recomputing.
    assert await load("user:157") == republished
    assert calls == ["user:157"], "recovery call recomputed instead of adopting shared"
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []


def test_sync_cold_granted_compute_fenced_by_mid_compute_exact_pattern_republication_with_raising_release(
    monkeypatch,
):
    """Sync twin: exact-key pattern + republication fences a granted
    cold compute that returns."""
    backend = _TokenGuardBackend()
    backend.fail_release_sync = True
    _wire(monkeypatch, backend)
    calls = []
    invalidated = []
    started = threading.Event()
    gate = threading.Event()

    @decorators.cached(
        ttl=60,
        prefix="cwfence_sync_cold_granted_pattern_exact_republish_relraise",
        cross_worker_flight=True,
    )
    def load(key):
        calls.append(key)
        started.set()
        gate.wait(timeout=3)
        return {"v": len(calls), "key": key}

    key = generate_cache_key(load.cache_key_prefix, "user:158")
    claim_key = decorators._cross_worker_claim_key(key)
    republished = {"v": 100, "key": "user:158"}

    def granted_acquire(key_arg, timeout=None, lock_timeout=None):
        assert key_arg == claim_key
        assert timeout == _CROSS_WORKER_WAIT_TIMEOUT_SECONDS
        assert lock_timeout == _CROSS_WORKER_CLAIM_TTL_SECONDS * 1000
        backend.acquire_attempts += 1
        return backend._issue(key_arg)

    monkeypatch.setattr(backend, "acquire_lock", granted_acquire)

    outcome = {}

    def run_load():
        try:
            outcome["value"] = load("user:158")
        except BaseException as exc:  # surfaced by the assertions below
            outcome["error"] = exc

    worker = threading.Thread(target=run_load, daemon=True)
    worker.start()
    assert started.wait(timeout=3), "sync cold granted compute never started"

    # Namespace mutation lands mid-compute via the exact-key pattern
    # API and a sibling republishes a new value; the finally release backend
    # then raises behind the returned value.
    invalidated.append(operations.invalidate_pattern(key))
    backend.store[key] = republished
    gate.set()
    worker.join(timeout=3)
    assert not worker.is_alive(), "sync cold granted compute never finished"
    assert "error" not in outcome, (
        f"sync cold granted compute raised {outcome.get('error')!r}"
    )
    assert outcome["value"] == {"v": 1, "key": "user:158"}
    # One shared DEL from the direct-DEL path; no local copy existed.
    assert invalidated == [1]
    assert calls == ["user:158"]
    first_token = backend.issued_tokens[0]
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}, (
        "pattern-fenced sync cold granted compute leaked its claim"
    )
    assert key not in _mem_cache, (
        "pattern-fenced sync cold granted compute installed L1"
    )
    assert key not in decorators._swr_meta
    assert backend.store[key] == republished, (
        "pattern-fenced sync cold granted compute clobbered the republished shared copy"
    )
    assert backend.set_calls == []

    assert load("user:158") == republished
    assert calls == ["user:158"], "recovery call recomputed instead of adopting shared"
    assert backend.release_attempts == [(claim_key, first_token)]
    assert backend.holders == {claim_key: first_token}
    assert _mem_cache[key][1] == republished
    assert backend.store[key] == republished
    assert backend.set_calls == []
