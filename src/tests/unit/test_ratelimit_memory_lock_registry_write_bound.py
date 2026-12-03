"""The in-memory rate-limit Lock pool is bounded on the WRITE path.

``MemoryStorage`` caps ``_buckets`` on every write (``_enforce_cap_locked``),
but the per-key ``_locks`` dict was only reclaimed by ``_cleanup_expired``,
which is reached solely from ``get_bucket`` -- a read. Every mutating entry
point (``increment``, ``get_and_set``, ``eval_token_bucket``, ...) calls
``_get_lock`` and mints a fresh ``threading.Lock`` for a new key, yet none of
them ever triggered reclamation. A write-only workload -- a flood of distinct
attacker-chosen keys that is never read back -- therefore grew ``_locks``
without limit, pinning a Lock object per key for the whole process lifetime.

This test writes many distinct keys and never reads them back, then asserts
the Lock registry stays bounded just like the bucket registry.
"""

from src.core.ratelimit.storage.memory import MemoryStorage


def test_write_only_key_flood_bounds_lock_registry():
    # Long cleanup interval: no time-based sweep can rescue the write path.
    store = MemoryStorage(cleanup_interval=10_000.0, max_buckets=64)

    flood = 4000
    for i in range(flood):
        # increment() is a pure write: _get_lock mints a Lock, then the bucket
        # is committed. get_bucket()/_maybe_cleanup() is NEVER called.
        store.increment(f"attacker-key-{i}", "hits", 1)

    # The bucket map is capped on writes already; the Lock pool must be too.
    assert len(store._buckets) <= store._max_buckets
    assert len(store._locks) <= 2 * store._lock_max, (
        f"_locks grew to {len(store._locks)} after {flood} write-only keys "
        f"(cap {store._lock_max}) -- reclamation ran only on reads"
    )
