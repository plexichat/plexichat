"""
Thread-safe bounded LRU cache used by the API app factory.

Extracted from app.py to keep that module focused on application
wiring; import site in app.py is unchanged in behavior.

The cache is instrumented with hit/miss/eviction counters so its effectiveness
can be observed at runtime and asserted in regression tests. All counters are
updated under the same lock as the underlying dict, so they stay consistent
under concurrent access.
"""

from collections import OrderedDict
import threading
import time


class LRUCache:
    """Thread-safe bounded LRU cache that behaves like a dict for get/setitem/contains.

    ``ttl_seconds`` optionally bounds how long an entry may be served.
    The default (``None``) preserves the historical behaviour -- entries
    live until eviction -- for caches whose values are pure functions of
    their keys. Callers caching rows or payloads that a peer worker can
    mutate or delete must pass a TTL: invalidation hooks are
    process-local, so without one a warm entry on this worker can outlive
    a peer's delete/rewrite for the process lifetime (bounded cross-node
    staleness requires the TTL; see the media attachment caches).
    """

    def __init__(self, maxsize: int = 1024, ttl_seconds=None, clock=None):
        if maxsize < 1:
            raise ValueError("LRUCache maxsize must be at least 1")
        self._cache: OrderedDict = OrderedDict()
        self._maxsize = maxsize
        self._ttl = (
            None
            if ttl_seconds is None
            else max(0.0, float(ttl_seconds))
        )
        self._clock = clock or time.monotonic
        # key -> monotonic deadline; only populated when a TTL is set.
        self._expires: dict = {}
        self._lock = threading.Lock()
        self._hits = 0
        self._misses = 0
        self._evictions = 0
        self._expired = 0
        self._expired = 0

    def _deadline_locked(self):
        return None if self._ttl is None else self._clock() + self._ttl

    def _drop_if_expired_locked(self, key) -> bool:
        """Remove ``key`` if its TTL deadline has passed. Caller holds lock."""
        if self._ttl is None:
            return False
        deadline = self._expires.get(key)
        if deadline is None or deadline > self._clock():
            return False
        self._cache.pop(key, None)
        self._expires.pop(key, None)
        self._expired += 1
        return True

    @property
    def maxsize(self) -> int:
        """The upper bound on the number of cached entries."""
        return self._maxsize

    def __len__(self) -> int:
        with self._lock:
            return len(self._cache)

    def get(self, key, default=None):
        with self._lock:
            if key in self._cache and not self._drop_if_expired_locked(key):
                self._cache.move_to_end(key)
                self._hits += 1
                return self._cache[key]
            self._misses += 1
            return default

    def __setitem__(self, key, value):
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
            self._cache[key] = value
            if self._ttl is not None:
                self._expires[key] = self._deadline_locked()
            # Bounded by construction: every insertion over the cap evicts the
            # least-recently-used entry, and the eviction is counted so callers
            # can see when the bound is actively churning.
            while len(self._cache) > self._maxsize:
                evicted, _ = self._cache.popitem(last=False)
                self._expires.pop(evicted, None)
                self._evictions += 1

    def __contains__(self, key):
        with self._lock:
            return key in self._cache and not self._drop_if_expired_locked(key)

    def pop(self, key, default=None):
        with self._lock:
            self._expires.pop(key, None)
            return self._cache.pop(key, default)

    def clear(self) -> None:
        """Remove all entries (counters are untouched)."""
        with self._lock:
            self._cache.clear()
            self._expires.clear()

    def stats(self) -> dict:
        """Return a snapshot of hit/miss/eviction counters and current size."""
        with self._lock:
            return {
                "hits": self._hits,
                "misses": self._misses,
                "evictions": self._evictions,
                "expired": self._expired,
                "size": len(self._cache),
                "maxsize": self._maxsize,
                "ttl_seconds": self._ttl,
            }

    def reset_stats(self) -> None:
        """Zero the counters without disturbing cached entries."""
        with self._lock:
            self._hits = 0
            self._misses = 0
            self._evictions = 0
