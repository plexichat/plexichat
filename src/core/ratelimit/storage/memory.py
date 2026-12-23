"""
In-memory storage backend for rate limiting.
Thread-safe implementation for single-instance deployments.
"""

import secrets
import threading
import time
from collections import OrderedDict
from typing import Optional, List, Dict, Any, Callable
from .base import RateLimitStorage


class MemoryStorage(RateLimitStorage):
    """Thread-safe in-memory storage for rate limit buckets."""

    # F8: every bucket write carries a TTL so crafted distinct keys expire
    # instead of accumulating forever. Keep in sync with ValkeyStorage.
    DEFAULT_BUCKET_TTL = 86400

    def __init__(self, cleanup_interval: float = 60.0, max_buckets: int = 100000):
        """
        Initialize memory storage.

        Args:
            cleanup_interval: Seconds between cleanup runs.
            max_buckets: Maximum number of buckets to store.
        """
        self._buckets: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
        self._ttls: Dict[str, float] = {}
        self._locks: Dict[str, threading.Lock] = {}
        # Fencing tokens for locks handed out via acquire_lock, keyed by the
        # same "lock:<key>" name used in _locks. threading.Lock has no owner
        # concept and can be released by any thread, so without this registry
        # release_lock(key, token) silently ignored the token: a wrong-token
        # or stale double-release freed a successor's lock.
        self._lock_owners: Dict[str, str] = {}
        self._global_lock = threading.RLock()
        self._cleanup_interval = cleanup_interval
        self._max_buckets = max_buckets
        # ``_lock_max`` bounds the orphan Lock pool so a long-running
        # process with heavy churn cannot leak entries indefinitely.
        # Set to 1.5x bucket limit so legitimate churn gets headroom
        # before eviction kicks in.
        self._lock_max = max(2, max_buckets + max_buckets // 2)
        self._last_cleanup = time.monotonic()

    def _maybe_cleanup(self) -> None:
        """Run cleanup if interval has passed."""
        now = time.monotonic()
        if now - self._last_cleanup >= self._cleanup_interval:
            self._cleanup_expired()
            self._last_cleanup = now

    def _cleanup_expired(self) -> None:
        """Remove expired buckets.

        SECURITY: the cleanup path used to also pop ``self._locks``,
        which let two concurrently-arriving callers re-create the
        per-key lock under the false impression they were serialising.
        We now keep every lock for the lifetime of the backend, but
        cap ``_locks`` separately using a generation counter so the
        dict cannot grow without bound. Entries whose keys no longer
        have a bucket are pruned (no callers we still need to bind).
        """
        now = time.monotonic()
        expired_keys = []
        with self._global_lock:
            for key, ttl_time in list(self._ttls.items()):
                if now >= ttl_time:
                    expired_keys.append(key)
            for key in expired_keys:
                self._buckets.pop(key, None)
                self._ttls.pop(key, None)
                # Intentional: do NOT pop ``self._locks`` here. See
                # the docstring for the race-condition rationale.
            if len(self._buckets) > self._max_buckets:
                self._enforce_cap_locked()
            # Cap the orphan-lock pool. We can safely drop entries
            # whose keys no longer have a bucket — those locks have
            # no callers we still need to serialise against. The
            # helper snapshots the keys view into a list first and
            # amortises the drops; see its docstring. The same helper
            # now also runs on the write path (via ``_get_lock``).
            self._prune_orphan_locks_locked()

    def _enforce_cap_locked(self) -> None:
        """Evict least-recently-used buckets while over ``max_buckets``.

        Caller must hold ``_global_lock``. F8: the cap applies on the WRITE
        path (not only on periodic cleanup) so a flood of distinct keys can
        never grow the dict without bound, even if ``cleanup_interval`` is
        huge.

        SCALING: this used to sort EVERY stored key by its ``last_update``
        field on every over-cap write -- O(n log n) per request at steady
        state (n = ``max_buckets``), inside ``_global_lock``, so one write
        stalled every other thread. Worse, most buckets (increments, window
        counters, lists) carry no ``last_update`` at all, so the sort order
        was arbitrary and could evict the very key just touched. ``_buckets``
        is now an ordered map moved to the end on every access, so eviction
        is a front pop: O(1) per evicted key and O(1) amortised per write.
        """
        excess = len(self._buckets) - self._max_buckets
        for _ in range(excess if excess > 0 else 0):
            oldest, _ = self._buckets.popitem(last=False)
            self._ttls.pop(oldest, None)

    def _touch_locked(self, key: str) -> None:
        """Mark ``key`` as most-recently used. Caller must hold ``_global_lock``.

        A no-op for a key evicted between the caller's read and this call;
        that bucket is gone by design and the caller's next write recreates
        it.
        """
        try:
            self._buckets.move_to_end(key)
        except KeyError:
            pass

    def _prune_orphan_locks_locked(self, keep_key: Optional[str] = None) -> None:
        """Cap the per-key Lock pool by dropping idle (bucket-less) locks.

        Caller must hold ``_global_lock``. A lock is only reclaimed when its
        key no longer has a bucket (no callers we still need to serialise
        against). ``keep_key`` is the key the caller is about to use and is
        never dropped: on the write paths the bucket is installed just AFTER
        ``_get_lock`` returns, so the fresh lock is briefly an orphan.

        This used to run only from :meth:`_cleanup_expired`, which is reached
        solely through ``get_bucket`` (a read). Every mutating entry point
        calls ``_get_lock`` first, so a write-only flood of distinct keys grew
        ``_locks`` without limit even though ``_buckets`` was capped. Evicting
        a bucket makes its lock an orphan, so there are always idle locks to
        drop once the pool is over budget.

        SCALING: the drop quota used to be ``overflow // 4 + 1``, which at the
        cap is exactly one lock. The pool therefore hovered one entry above
        ``_lock_max`` and the very next write re-ran this whole scan -- under
        ``_global_lock`` -- so a unique-key workload paid O(lock_max) per
        request (measured: 3 ms per write at 7500 locks). Drop a quarter of
        the cap instead, so one scan is amortised over ~``_lock_max / 4``
        insertions and each write is O(1).
        """
        if len(self._locks) <= self._lock_max:
            return
        orphan_keys = [
            k
            for k in list(self._locks.keys())
            if k not in self._buckets
            and k != keep_key
            # A lock handed out via acquire_lock may be held while its key
            # has no bucket; dropping its Lock object would let the next
            # caller mint a different Lock for the same logical key and run
            # concurrently with the holder.
            and k not in self._lock_owners
        ]
        if not orphan_keys:
            return
        target = self._lock_max - self._lock_max // 4
        drop_quota = max(1, len(self._locks) - target)
        for k in orphan_keys[:drop_quota]:
            self._locks.pop(k, None)

    def _get_lock(self, key: str) -> threading.Lock:
        """Get or create lock for a key."""
        with self._global_lock:
            if key not in self._locks:
                self._locks[key] = threading.Lock()
            # Bound the Lock pool on the WRITE path too: every mutating call
            # funnels through here, so this is the one place that guarantees a
            # key flood cannot grow ``_locks`` without a matching read.
            self._prune_orphan_locks_locked(keep_key=key)
            return self._locks[key]

    def _commit_bucket_locked(self, key: str, bucket: Dict[str, Any]) -> None:
        """Install ``bucket`` with a fresh TTL and enforce the bucket cap.

        Caller must hold ``_global_lock`` (and, for read-modify-write paths,
        the per-key lock). Centralising this makes every mutating write path
        agree on the F8 bounds: without the TTL the entry can never be reaped
        by :meth:`_cleanup_expired`, and without the cap a flood of distinct
        keys can grow ``_buckets`` without bound between cleanup passes.
        ``increment``/``get_and_set``/``add_to_list``/``trim_list`` used to
        skip both, unlike their Valkey counterparts.
        """
        self._buckets[key] = bucket
        self._touch_locked(key)
        self._ttls[key] = time.monotonic() + self.DEFAULT_BUCKET_TTL
        self._enforce_cap_locked()

    def get_bucket(self, key: str) -> Optional[Dict[str, Any]]:
        """Get bucket state by key.

        PER-KEY LOCK: previously held ``self._global_lock`` (a
        reentrant lock) for the entire read, serialising every rate
        limit lookup across the process. That made the read path
        a contention hot-spot under burst traffic. We now hold the
        per-key lock only long enough to check TTL and snapshot the
        bucket reference, which is enough because:
          - ``self._buckets`` / ``self._ttls`` mutation happens only
            under ``_global_lock`` (cleanup, ``delete_bucket``,
            etc.), so an atomic ``.get()`` snapshot is consistent;
          - the per-key lock guarantees no concurrent
            ``eval_token_bucket`` / ``increment`` is mid-mutation for
            this same key during the snapshot.
        Net effect: reads no longer contend with each other
        process-wide, apart from the O(1) LRU recency touch below
        (a single ``move_to_end`` under ``_global_lock``).
        """
        self._maybe_cleanup()
        lock = self._get_lock(key)
        with lock:
            ttl_time = self._ttls.get(key)
            if ttl_time is not None and time.monotonic() >= ttl_time:
                # Eviction happens under the global lock so a
                # concurrent ``delete_bucket`` from cleanup can't
                # race against us here.
                with self._global_lock:
                    if key in self._ttls and time.monotonic() >= self._ttls[key]:
                        self._buckets.pop(key, None)
                        self._ttls.pop(key, None)
                return None
            # SECURITY: return a COPY of the bucket state, never the live
            # internal dict. Callers (e.g. RateLimitManager legacy
            # read-modify-write paths) treat the result as a private
            # snapshot; handing out the live reference let them mutate
            # shared state entirely outside the per-key lock.
            bucket = self._buckets.get(key)
            if bucket is None:
                return None
            # Recency touch for the LRU cap: a read is an access too, so a hot
            # key that is only read must not be evicted ahead of a cold one.
            # O(1) under the global lock; the eviction itself also runs there.
            with self._global_lock:
                self._touch_locked(key)
            return dict(bucket)

    def set_bucket(
        self, key: str, state: Dict[str, Any], ttl: Optional[float] = None
    ) -> None:
        """Set bucket state."""
        with self._global_lock:
            self._buckets[key] = state
            self._touch_locked(key)
            if ttl is not None:
                self._ttls[key] = time.monotonic() + ttl
            elif key in self._ttls:
                del self._ttls[key]
            # F8: enforce the bucket cap on the write path.
            self._enforce_cap_locked()

    def delete_bucket(self, key: str) -> bool:
        """Delete a bucket.

        SECURITY: do NOT pop ``self._locks[key]`` here. Doing so
        would let the next concurrent caller re-create the per-key
        lock under the false impression that fresh state was being
        protected, while the previous holder is still blocked on the
        dropped Lock object. The lock stays until the bucket re-uses
        the same key (which is harmless; both threads will acquire
        the same Lock).
        """
        with self._global_lock:
            existed = key in self._buckets
            self._buckets.pop(key, None)
            self._ttls.pop(key, None)
            # ``self._locks``: preserved on purpose.
            return existed

    def get_keys_by_prefix(self, prefix: str) -> List[str]:
        """Get all keys matching a prefix."""
        with self._global_lock:
            return [k for k in self._buckets.keys() if k.startswith(prefix)]

    def delete_by_prefix(self, prefix: str) -> int:
        """Delete all keys matching a prefix.

        SECURITY: see :meth:`delete_bucket` for the rationale on
        preserving the per-key locks.
        """
        with self._global_lock:
            keys_to_delete = [k for k in self._buckets.keys() if k.startswith(prefix)]
            for key in keys_to_delete:
                self._buckets.pop(key, None)
                self._ttls.pop(key, None)
                # ``self._locks``: preserved on purpose.
            return len(keys_to_delete)

    def clear_all(self) -> None:
        """Clear all stored buckets.

        SECURITY: ``self._locks`` is preserved across ``clear_all``
        to match the rationale in :meth:`delete_bucket`. If a thread
        is mid-acquire on a Lock for an evicted key, the next
        ``_get_lock`` call MUST hand back the same Lock instance to
        keep serialisation working. Wiping ``_locks`` here would
        create a window where two callers race against the same
        logical key on different Lock objects.
        """
        with self._global_lock:
            self._buckets.clear()
            self._ttls.clear()
            # ``self._locks``: preserved on purpose.

    def increment(self, key: str, field: str, amount: int = 1) -> int:
        """Atomically increment a field in a bucket."""
        lock = self._get_lock(key)
        with lock:
            bucket = self._buckets.get(key, {})
            current = bucket.get(field, 0)
            new_value = current + amount
            bucket[field] = new_value
            with self._global_lock:
                self._commit_bucket_locked(key, bucket)
            return new_value

    def get_and_set(self, key: str, field: str, value: Any, default: Any = None) -> Any:
        """Atomically get current value and set new value."""
        lock = self._get_lock(key)
        with lock:
            bucket = self._buckets.get(key, {})
            previous = bucket.get(field, default)
            bucket[field] = value
            with self._global_lock:
                self._commit_bucket_locked(key, bucket)
            return previous

    def add_to_list(
        self, key: str, field: str, value: Any, max_size: int = 1000
    ) -> int:
        """Add value to a list field, maintaining max size."""
        lock = self._get_lock(key)
        with lock:
            bucket = self._buckets.get(key, {})
            lst = bucket.get(field, [])
            if not isinstance(lst, list):
                lst = []
            lst.append(value)
            if len(lst) > max_size:
                lst = lst[-max_size:]
            bucket[field] = lst
            with self._global_lock:
                self._commit_bucket_locked(key, bucket)
            return len(lst)

    def trim_list(self, key: str, field: str, min_value: Any) -> int:
        """Remove list items less than min_value."""
        lock = self._get_lock(key)
        with lock:
            bucket = self._buckets.get(key, {})
            lst = bucket.get(field, [])
            if not isinstance(lst, list):
                return 0
            original_len = len(lst)
            lst = [v for v in lst if v >= min_value]
            bucket[field] = lst
            with self._global_lock:
                self._commit_bucket_locked(key, bucket)
            return original_len - len(lst)

    def acquire_lock(self, key: str, timeout: float = 1.0) -> Optional[str]:
        """Acquire a lock for external atomic operations.

        Returns a unique fencing token per acquisition. The caller must
        present it to :meth:`release_lock`; a release carrying any other
        token (or none) is ignored so it cannot free a successor's lock.
        """
        lock_key = f"lock:{key}"
        lock = self._get_lock(lock_key)
        if not lock.acquire(timeout=timeout):
            return None
        token = secrets.token_hex(16)
        with self._global_lock:
            self._lock_owners[lock_key] = token
        return token

    def release_lock(self, key: str, token: Optional[str] = None) -> None:
        """Release a lock only while ``token`` is its recorded owner.

        Owner-validation mirrors the Valkey backend's compare-and-delete:
        a stale holder double-releasing, or a caller passing the default
        ``token=None``, must never free a lock a successor now holds.
        """
        if not token:
            return
        lock_key = f"lock:{key}"
        with self._global_lock:
            if self._lock_owners.get(lock_key) != token:
                return
            del self._lock_owners[lock_key]
            lock = self._locks.get(lock_key)
            if lock is None:
                return
            try:
                lock.release()
            except RuntimeError:
                pass

    def update_bucket(
        self,
        key: str,
        mutate_fn: Callable[[Dict[str, Any]], None],
        ttl: Optional[float] = None,
    ) -> None:
        """Read-modify-write a bucket atomically under the per-key lock.

        SECURITY: legacy rate-limit algorithms perform
        get_bucket()->mutate->set_bucket(). Doing that with separate
        public calls lets two concurrent requests both read the same
        snapshot and the later write clobber the earlier one (effective
        limit bypass). This method holds the SAME per-key lock used by
        ``eval_token_bucket`` / ``increment`` across the whole
        read-modify-write and installs a fresh (copy-on-write) state
        dict atomically, so concurrent mutations of one bucket are
        serialised and no field is lost.
        """
        lock = self._get_lock(key)
        with lock:
            now = time.monotonic()
            with self._global_lock:
                existing = self._buckets.get(key)
            state: Dict[str, Any] = dict(existing) if existing is not None else {}

            mutate_fn(state)

            with self._global_lock:
                self._buckets[key] = state
                self._touch_locked(key)
                if ttl is not None:
                    self._ttls[key] = now + ttl
                elif key in self._ttls:
                    del self._ttls[key]
                # F8: bound key growth on the write path.
                self._enforce_cap_locked()

    def eval_token_bucket(
        self, key: str, capacity: int, refill_rate: float, cost: int, ttl: int = 86400
    ) -> tuple:
        """Atomically evaluate a token bucket with copy-on-write state.

        SECURITY: the previous implementation forwarded through
        ``self.get_bucket`` (which only briefly holds ``_global_lock``)
        and ``self.set_bucket`` (which REPLACES the entire state
        dict). Two concurrent ``increment`` + ``eval_token_bucket``
        callers could each see / write the *shared* dict reference,
        so the second writer's ``set_bucket`` clobbered any
        additional fields the first writer had merged in
        (lost-update). We now build a fresh state dict under the
        per-key lock, mutate only the bucket-relevant fields, and
        install the fresh dict atomically under both locks — no
        field from outside ``eval_token_bucket`` can be lost even if
        the bucket is concurrently ``increment``-ed.
        """
        lock = self._get_lock(key)
        with lock:
            now = time.monotonic()
            with self._global_lock:
                existing = self._buckets.get(key)
            bucket: Dict[str, Any] = dict(existing) if existing is not None else {}

            tokens = float(bucket.get("tokens", float(capacity)))
            last_update = float(bucket.get("last_update", now))

            elapsed = now - last_update
            tokens = min(float(capacity), tokens + elapsed * refill_rate)

            if tokens >= cost:
                tokens -= cost
                allowed = True
            else:
                allowed = False

            bucket["tokens"] = tokens
            bucket["last_update"] = now
            with self._global_lock:
                self._buckets[key] = bucket
                self._touch_locked(key)
                if ttl is not None:
                    self._ttls[key] = now + ttl
                else:
                    self._ttls.pop(key, None)
                # F8: bound key growth on the write path.
                self._enforce_cap_locked()

            remaining = int(tokens)
            reset_after = (cost - tokens) / refill_rate if not allowed else 0.0

            return allowed, remaining, max(0.0, reset_after)

    def eval_token_bucket_with_secondary(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        hourly_limit: Optional[int],
        daily_limit: Optional[int],
        unix_now: float,
        effective_limit: int,
        ttl: int = 86400,
        apply_secondary: Optional[Callable[[Dict[str, Any]], Optional[float]]] = None,
    ) -> tuple:
        """Atomically spend a token AND apply hourly/daily quotas in ONE pass.

        The default composing implementation in
        :class:`~.base.RateLimitStorage` runs ``eval_token_bucket`` and then
        a second locked ``update_bucket`` pass over the same bucket. The
        default global/user/IP configs all carry hourly+daily quotas, so
        that composition paid two per-key-lock acquisitions, two state
        copies and two installs per layer (three layers per request) on
        the default single-instance backend. Here a single locked
        copy-on-write pass does both, mirroring the fused Valkey script:
        the secondary callback runs (and may refund the token in place)
        before the state is installed, so a denial or a raising callback
        leaves no half-applied bucket behind. ``remaining`` is taken
        before any refund, exactly as the composing path reports it.
        """
        lock = self._get_lock(key)
        with lock:
            now = time.monotonic()
            with self._global_lock:
                existing = self._buckets.get(key)
            bucket: Dict[str, Any] = dict(existing) if existing is not None else {}

            tokens = float(bucket.get("tokens", float(capacity)))
            last_update = float(bucket.get("last_update", now))

            elapsed = now - last_update
            tokens = min(float(capacity), tokens + elapsed * refill_rate)

            if tokens >= cost:
                tokens -= cost
                allowed = True
            else:
                allowed = False

            bucket["tokens"] = tokens
            # Install the refill stamp before the secondary callback so
            # its quota clock reads the same high-water mark the
            # composing path's second pass would have read.
            bucket["last_update"] = now
            remaining = int(tokens)
            reset_after = (cost - tokens) / refill_rate if not allowed else 0.0

            applied = True
            if allowed and (hourly_limit or daily_limit):
                if apply_secondary is None:
                    # Cannot verify the quota mutation -> fail closed,
                    # as the composing implementation does.
                    applied = False
                else:
                    denied_reset = apply_secondary(bucket)
                    if denied_reset is not None:
                        allowed = False
                        reset_after = denied_reset

            with self._global_lock:
                self._buckets[key] = bucket
                self._touch_locked(key)
                if ttl is not None:
                    self._ttls[key] = now + ttl
                else:
                    self._ttls.pop(key, None)
                # F8: bound key growth on the write path.
                self._enforce_cap_locked()

            return allowed, remaining, max(0.0, reset_after), applied

    def get_stats(self) -> Dict[str, Any]:
        """Get storage statistics."""
        with self._global_lock:
            return {
                "bucket_count": len(self._buckets),
                "ttl_count": len(self._ttls),
                "lock_count": len(self._locks),
                "max_buckets": self._max_buckets,
            }

    # ------------------------------------------------------------------
    # Async API
    # ------------------------------------------------------------------
    # These deliberately call straight through instead of inheriting the
    # ``asyncio.to_thread`` defaults, for two reasons:
    #
    # 1. CORRECTNESS. acquire_lock/release_lock wrap a ``threading.Lock``,
    #    and a Lock must be released by the thread that acquired it. Under
    #    the default offload, the acquire could run on one pool thread and
    #    the release on another, so ``release`` would raise RuntimeError --
    #    which acquire_lock's caller swallows -- and the lock would stay
    #    held forever, deadlocking that key. Pinning both to the caller's
    #    thread keeps lock ownership intact.
    #
    # 2. COST. Everything here is an in-process dict operation. There is no
    #    I/O to get out of the way, so a thread hop per operation is pure
    #    overhead on the per-request hot path.

    async def aget_bucket(self, key: str) -> Optional[Dict[str, Any]]:
        return self.get_bucket(key)

    async def aset_bucket(
        self, key: str, state: Dict[str, Any], ttl: Optional[float] = None
    ) -> None:
        self.set_bucket(key, state, ttl)

    async def adelete_bucket(self, key: str) -> bool:
        return self.delete_bucket(key)

    async def aget_keys_by_prefix(self, prefix: str) -> List[str]:
        return self.get_keys_by_prefix(prefix)

    async def adelete_by_prefix(self, prefix: str) -> int:
        return self.delete_by_prefix(prefix)

    async def aclear_all(self) -> None:
        self.clear_all()

    async def aincrement(self, key: str, field: str, amount: int = 1) -> int:
        return self.increment(key, field, amount)

    async def aget_and_set(
        self, key: str, field: str, value: Any, default: Any = None
    ) -> Any:
        return self.get_and_set(key, field, value, default)

    async def aadd_to_list(
        self, key: str, field: str, value: Any, max_size: int = 1000
    ) -> int:
        return self.add_to_list(key, field, value, max_size)

    async def atrim_list(self, key: str, field: str, min_value: Any) -> int:
        return self.trim_list(key, field, min_value)

    async def aacquire_lock(self, key: str, timeout: float = 1.0) -> Optional[str]:
        return self.acquire_lock(key, timeout)

    async def arelease_lock(self, key: str, token: Optional[str] = None) -> None:
        self.release_lock(key, token)

    async def aeval_token_bucket(
        self, key: str, capacity: int, refill_rate: float, cost: int, ttl: int = 86400
    ) -> tuple:
        return self.eval_token_bucket(key, capacity, refill_rate, cost, ttl)

    async def aeval_token_bucket_with_secondary(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        hourly_limit: Optional[int],
        daily_limit: Optional[int],
        unix_now: float,
        effective_limit: int,
        ttl: int = 86400,
        apply_secondary: Optional[Callable[[Dict[str, Any]], Optional[float]]] = None,
    ) -> tuple:
        return self.eval_token_bucket_with_secondary(
            key,
            capacity,
            refill_rate,
            cost,
            hourly_limit,
            daily_limit,
            unix_now,
            effective_limit,
            ttl,
            apply_secondary,
        )

    async def aupdate_bucket(
        self,
        key: str,
        mutate_fn: Callable[[Dict[str, Any]], None],
        ttl: Optional[float] = None,
    ) -> None:
        self.update_bucket(key, mutate_fn, ttl)

    async def aclose(self) -> None:
        self.close()
