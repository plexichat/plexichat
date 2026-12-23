"""Over-cap writes must do constant work, not a full scan of every bucket.

``MemoryStorage._enforce_cap_locked`` ran the bucket cap on every write path
(``_commit_bucket_locked``, ``set_bucket``, ``update_bucket``,
``eval_token_bucket``, ``eval_token_bucket_with_secondary``). Its old body
sorted EVERY stored key by the bucket's ``last_update`` field:

    oldest_keys = sorted(self._buckets.keys(),
                         key=lambda k: self._buckets[k].get("last_update", 0))

That is O(n log n) work -- and n dict reads -- per request once the store sits
at ``max_buckets``, executed while holding ``_global_lock``, so a single write
stalled every other thread in the process. Most buckets (increments, window
counters, list fields) carry no ``last_update`` at all, so the order was
arbitrary and could evict the key just touched.

These tests count the bucket reads performed during over-cap writes and pin
that the count is independent of ``max_buckets``, plus the LRU order the
constant-time eviction now relies on.

The same file also bounds the per-key Lock pool, and its prune used to drop
only the exact overflow (``overflow // 4 + 1`` == 1 at the cap), so the pool
hovered one entry above ``_lock_max`` and the next write re-ran the full scan.
A unique-key workload therefore paid O(lock_max) per request under
``_global_lock``. The second half of this file pins that the prune scan is
amortised instead of per-write.
"""

from collections import OrderedDict

from src.core.ratelimit.storage.memory import MemoryStorage


class _CountingBuckets(OrderedDict):
    """Ordered bucket map that counts ``__getitem__`` reads.

    The old sort read every bucket through ``self._buckets[key]``; the
    constant-time eviction only uses ``popitem``/``move_to_end``, which never
    dispatch to ``__getitem__``.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.reads = 0

    def __getitem__(self, key):
        self.reads += 1
        return super().__getitem__(key)


class _CountingLocks(dict):
    """Lock pool that counts full scans (``keys()``) of the pool."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.scans = 0

    def keys(self):
        self.scans += 1
        return super().keys()


def _reads_during_over_cap_writes(cap: int, writes: int = 20) -> int:
    storage = MemoryStorage(cleanup_interval=10_000.0, max_buckets=cap)
    for i in range(cap):
        storage.increment(f"k{i}", "hits", 1)

    counting = _CountingBuckets(storage._buckets)
    storage._buckets = counting
    for i in range(writes):
        # New keys: every write is over the cap and must evict one bucket.
        storage.increment(f"new{i}", "hits", 1)
    return counting.reads


def test_over_cap_write_work_does_not_grow_with_max_buckets():
    small = _reads_during_over_cap_writes(8)
    large = _reads_during_over_cap_writes(512)

    assert large == small, (
        f"bucket reads per over-cap write scale with the cap: {small} at cap=8 "
        f"vs {large} at cap=512 -- the eviction is scanning/sorting every key"
    )
    assert large < 20, (
        f"{large} bucket reads for 20 over-cap writes: eviction must be O(1) per write"
    )


def test_over_cap_eviction_is_lru_and_keeps_bound():
    storage = MemoryStorage(cleanup_interval=10_000.0, max_buckets=4)
    for i in range(4):
        storage.increment(f"k{i}", "hits", 1)

    # Touch the oldest bucket, then add one new key: the coldest remaining
    # key (k1) must be the victim, not the one just used.
    storage.increment("k0", "hits", 1)
    storage.increment("new0", "hits", 1)

    stats = storage.get_stats()
    assert stats["bucket_count"] == 4
    assert stats["ttl_count"] == 4, "evicted buckets must drop their TTL entry too"
    assert "k0" in storage._buckets, "recently used bucket was evicted as if cold"
    assert "k1" not in storage._buckets
    assert "new0" in storage._buckets


def test_reads_refresh_recency():
    storage = MemoryStorage(cleanup_interval=10_000.0, max_buckets=3)
    for i in range(3):
        storage.increment(f"k{i}", "hits", 1)

    storage.get_bucket("k0")  # read-only access must count as a use
    storage.increment("new0", "hits", 1)

    assert "k0" in storage._buckets
    assert "k1" not in storage._buckets
    assert len(storage._buckets) == 3


def test_lock_pool_prune_scan_is_amortised_not_per_write():
    storage = MemoryStorage(cleanup_interval=10_000.0, max_buckets=64)
    counting = _CountingLocks()
    storage._locks = counting

    flood = 4000
    for i in range(flood):
        storage.increment(f"attacker:{i}", "hits", 1)

    # The pool stays bounded ...
    assert len(storage._locks) <= 2 * storage._lock_max
    # ... and the full-pool scan runs once per quarter-cap of insertions,
    # not once per write (the old quota of overflow//4+1 was 1 at the cap).
    assert counting.scans <= flood // (storage._lock_max // 4) + 2, (
        f"{counting.scans} full lock-pool scans for {flood} writes: the prune "
        "is re-scanning the whole pool on every write"
    )
