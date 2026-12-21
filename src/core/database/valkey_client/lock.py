import asyncio
import importlib
import random
import secrets
import threading
import time
from typing import Any, Optional, cast

import utils.logger as logger

from .base import ValkeyClientBase

# NOTE: the leading/inner indentation below is load-bearing. GLIDE keys
# server-side script caching on the SHA1 of the source, and the test double
# in src/tests/test_valkey.py matches on that same hash, so reindenting
# this literal would silently change the script's identity.
_RELEASE_SCRIPT = """
        if redis.call("get", KEYS[1]) == ARGV[1] then
            return redis.call("del", KEYS[1])
        else
            return 0
        end
        """


# Extend a held lock's lease only while the caller still owns the key. The
# token comparison and PEXPIRE run in one Lua round trip: after the original
# TTL another worker's SET NX may have replaced the value, and a stale holder
# must never be able to bump the new owner's lease. Returns 0 on a token
# mismatch so the caller can fail closed and stop writing. As with
# _RELEASE_SCRIPT, the indentation of this literal is load-bearing for GLIDE
# script caching (the test double keys on the same script SHA1).
_RENEW_SCRIPT = """
        if redis.call("get", KEYS[1]) == ARGV[1] then
            return redis.call("pexpire", KEYS[1], ARGV[2])
        else
            return 0
        end
        """

# A renewal may never grant an unbounded lease: a worker that renews and then
# stalls or crashes must not lock every other node out forever.
_MAX_LOCK_TTL_MS = 300_000


def _bounded_lock_ttl_ms(lock_timeout: int) -> int:
    """Clamp a renewal TTL to a positive, bounded millisecond value (0=bad)."""
    try:
        ttl = int(lock_timeout)
    except (TypeError, ValueError, OverflowError):
        return 0
    if ttl <= 0:
        return 0
    return min(ttl, _MAX_LOCK_TTL_MS)


def _script_applied(result: Any) -> bool:
    """Whether an owner-validated Lua script reports it applied (returns 1).

    The scripts return integer ``1``/``0``; only an exact ``1`` proves the
    token still owned the key. Truthiness is not a substitute: a script
    result arriving as ``"0"``/``b"0"`` (or any other unreadable value) is
    truthy, and ``bool(result)`` read that as a successful release/renewal --
    a stale holder kept writing under a lease it no longer owned. An
    unreadable result fails closed like a backend error. That includes a
    fractional float: ``int(1.5) == 1`` truncated to a successful verdict,
    so reject non-integer floats outright (mirrors the snowflake lease
    refresh verdict).
    """
    try:
        if isinstance(result, float) and not result.is_integer():
            return False
        return int(result) == 1
    except (TypeError, ValueError, OverflowError):
        return False


# Contended-lock polling uses full-jitter exponential backoff. With a fixed
# poll interval every worker that began contending at the same instant stays
# phase-locked: once the holder releases, all N workers re-issue SET NX on the
# same tick, N-1 of them burn a round trip, and the whole herd resynchronises
# for the next tick. Jitter decorrelates the workers so aggregate load spreads
# across the interval instead of arriving in bursts; the exponential ramp
# (clamped to a ceiling) keeps an uncontended acquisition fast without hammering
# Valkey at a constant rate during a long stall. The ceiling equals the old
# fixed poll interval, so the worst-case per-worker rate never increases.
_INITIAL_BACKOFF_S = 0.005
_MAX_BACKOFF_S = 0.05


def _retry_delay(attempt: int, rng: Any = None) -> float:
    """Full-jitter exponential backoff for a failed lock acquisition.

    ``attempt`` is the zero-based index of the acquisition attempt that just
    failed. The delay is drawn uniformly from ``[0, ceiling]`` where
    ``ceiling = min(_MAX_BACKOFF_S, _INITIAL_BACKOFF_S * 2**attempt)``. ``rng``
    is injectable so tests can assert the exact schedule; production uses the
    module-level ``random``.
    """
    generator = rng if rng is not None else random
    # Cap the exponent so an absurd attempt count cannot overflow the float
    # conversion (the ceiling is clamped long before this matters).
    ceiling = min(_MAX_BACKOFF_S, _INITIAL_BACKOFF_S * (2 ** min(attempt, 32)))
    return float(generator.uniform(0.0, ceiling))


# Bounds for a lease held across a long-running critical section. Refresh
# well inside the TTL (never at/after expiry) and cap the number of extensions
# so a wedged holder cannot exclude every other worker indefinitely.
_MIN_RENEW_INTERVAL_MS = 250
_MAX_LEASE_RENEWALS = 12


def _lease_client(client: Any) -> Any:
    """Client to use for a held lease, following a broker failover.

    ``ValkeyClient`` marks itself broken on a broker/connection error and the
    process-wide singleton swaps in a fresh client on the next access. A lease
    captures the client when it is acquired, so after a failover every renewal
    kept calling the retired object, which raises before it can reach the
    broker: the lease could never be renewed even though a healthy replacement
    was already installed, aborting a long critical section as "lost".
    Adopt the replacement only when the held client is unusable -- a healthy
    client (or a lightweight test double without the broker's marker) is never
    swapped for unrelated process state. The original client is returned while
    the broker is still down so the caller keeps failing closed and retries on
    a later tick instead of adopting another dead handle.
    """
    if not getattr(client, "_broken", False):
        return client
    try:
        from src.core.database import get_valkey_client

        replacement = get_valkey_client()
    except Exception:
        return client
    if replacement is None or replacement is client:
        return client
    if getattr(replacement, "_broken", False):
        return client
    return replacement


class LeaseLostError(RuntimeError):
    """A held distributed lease was reclaimed or could not be refreshed."""


class RenewingLease:
    """A TTL lock kept alive while a long critical section runs.

    ``renew_lock`` extends the lease only while this holder's token still owns
    the key, so a stale holder can never bump a successor's TTL. Every refresh
    is bounded: the TTL is clamped, the interval is a fraction of the TTL, and
    the extension count is capped. A failed refresh marks the lease lost (fail
    closed); ``tick()``/``check()`` then refuse to let the caller keep working
    under a stale claim. ``release()`` deletes the key only while we still own
    it (the broker compares the token before deleting).

    A background refresher is optional so tests can drive ``tick()`` with an
    injected clock and no threads or sleeps.
    """

    def __init__(
        self,
        client,
        key,
        token,
        lock_timeout,
        *,
        renew_interval_ms=None,
        clock=None,
        max_renewals=_MAX_LEASE_RENEWALS,
        heartbeat=True,
    ):
        self.client = client
        self.key = key
        self.token = token
        self.ttl_ms = _bounded_lock_ttl_ms(lock_timeout)
        interval = renew_interval_ms
        if interval is None:
            interval = max(_MIN_RENEW_INTERVAL_MS, self.ttl_ms // 3)
        self.interval_s = max(0.001, int(interval) / 1000.0)
        self._clock = clock if clock is not None else time.monotonic
        self._max_renewals = max(1, int(max_renewals))
        self._renewals = 0
        self._lost = False
        self._stop = threading.Event()
        self._thread = None
        self._next_due = self._clock() + self.interval_s
        if heartbeat:
            self.start()

    @property
    def lost(self):
        return self._lost

    @property
    def renewals(self):
        return self._renewals

    def renew(self):
        """Extend the lease now, owner-validated and bounded. False = lost."""
        if self._lost:
            return False
        if self._renewals >= self._max_renewals:
            self._lost = True
            return False
        self.client = _lease_client(self.client)
        renewer = getattr(self.client, "renew_lock", None)
        if not callable(renewer) or not self.token or self.ttl_ms == 0:
            self._lost = True
            return False
        try:
            ok = bool(renewer(self.key, self.token, self.ttl_ms))
        except Exception as e:
            logger.error(f"Failed to renew held lease for {self.key}: {e}")
            ok = False
        if not ok:
            self._lost = True
            return False
        self._renewals += 1
        return True

    def tick(self):
        """Renew once when due; return False as soon as the lease is lost."""
        if self._lost:
            return False
        if self._clock() < self._next_due:
            return True
        if not self.renew():
            return False
        self._next_due = self._clock() + self.interval_s
        return True

    def check(self):
        """Fail-closed hook: raise once the lease can no longer be trusted."""
        if self._lost:
            raise LeaseLostError(
                f"distributed lease for {self.key!r} was lost or could not be refreshed"
            )

    def start(self):
        """Start the bounded background refresher (idempotent)."""
        if self._thread is not None or self._lost:
            return
        self._thread = threading.Thread(
            target=self._run, name="valkey-lock-lease", daemon=True
        )
        self._thread.start()

    def _run(self):
        while not self._stop.wait(self.interval_s):
            if not self.tick() or self._lost:
                return

    def release(self):
        """Stop refreshing and release only while this token still owns it."""
        self._stop.set()
        thread, self._thread = self._thread, None
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=self.interval_s + 1.0)
        releaser = getattr(self.client, "release_lock", None)
        if not callable(releaser):
            return False
        try:
            return bool(releaser(self.key, self.token))
        except Exception as e:
            logger.error(f"Failed to release held lease for {self.key}: {e}")
            return False


class LockMixin(ValkeyClientBase):
    """Distributed locks, in blocking and awaitable form.

    The awaitable form matters more than the blocking one on a serving
    loop: acquiring a contended lock spins, so ``aacquire_lock`` yields
    with ``asyncio.sleep`` between attempts instead of holding the loop
    for the whole timeout.
    """

    def acquire_lock(
        self, key: str, timeout: float = 10.0, lock_timeout: int = 30000
    ) -> Optional[str]:
        glide_sync = cast(Any, importlib.import_module("glide_sync"))
        ExpirySet = glide_sync.ExpirySet
        ExpiryType = glide_sync.ExpiryType
        ConditionalChange = glide_sync.ConditionalChange

        self._ensure_connected()
        client = self._client
        assert client is not None
        full_key = self._prefixed_key(f"lock:{self._sanitize_key(key)}")

        lock_token = secrets.token_hex(16)

        # A SET NX claim with no bounded expiry is unreclaimable: a worker
        # that crashes while holding it blocks every peer forever. Derive the
        # acquisition expiry from the same bounded helper the renewal path
        # uses and issue SET NX only when a valid TTL exists (fail closed).
        ttl_ms = _bounded_lock_ttl_ms(lock_timeout)
        if ttl_ms == 0:
            return None

        # A monotonic clock is used for the deadline: a wall-clock adjustment
        # (NTP step, manual change) mid-contention must not make a worker give
        # up early or spin far past its allotted window. The async twin uses
        # ``loop.time()`` for the same reason.
        start_time = time.monotonic()
        attempt = 0
        while time.monotonic() - start_time < timeout:
            result = client.set(
                full_key,
                lock_token,
                conditional_set=ConditionalChange.ONLY_IF_DOES_NOT_EXIST,
                expiry=ExpirySet(ExpiryType.MILLSEC, ttl_ms),
            )
            if result is not None:
                return lock_token
            time.sleep(_retry_delay(attempt))
            attempt += 1
        return None

    async def aacquire_lock(
        self, key: str, timeout: float = 10.0, lock_timeout: int = 30000
    ) -> Optional[str]:
        glide = cast(Any, importlib.import_module("glide"))
        ExpirySet = glide.ExpirySet
        ExpiryType = glide.ExpiryType
        ConditionalChange = glide.ConditionalChange

        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(f"lock:{self._sanitize_key(key)}")

        lock_token = secrets.token_hex(16)

        # Mirror the sync path: no SET NX without a valid bounded expiry.
        ttl_ms = _bounded_lock_ttl_ms(lock_timeout)
        if ttl_ms == 0:
            return None

        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        attempt = 0
        while loop.time() < deadline:
            result = await aclient.set(
                full_key,
                lock_token,
                conditional_set=ConditionalChange.ONLY_IF_DOES_NOT_EXIST,
                expiry=ExpirySet(ExpiryType.MILLSEC, ttl_ms),
            )
            if result is not None:
                return lock_token
            await asyncio.sleep(_retry_delay(attempt))
            attempt += 1
        return None

    def release_lock(self, key: str, token: str) -> bool:
        if not token:
            return False
        self._ensure_connected()

        try:
            # ``eval_lua`` applies the key prefix itself, so pass the SAME
            # sanitized-but-unprefixed name acquire_lock used. The previous
            # code passed the raw (unsanitized) f"lock:{key}" here, so any
            # key needing sanitization was acquired under one name and
            # released under another — the lock was never actually freed.
            result = self.eval_lua(
                _RELEASE_SCRIPT, [f"lock:{self._sanitize_key(key)}"], [token]
            )
            return _script_applied(result)
        except Exception as e:
            logger.error(f"Failed to release lock for {key}: {e}")
            return False

    async def arelease_lock(self, key: str, token: str) -> bool:
        if not token:
            return False
        self._ensure_aconnected()

        try:
            result = await self.aeval_lua(
                _RELEASE_SCRIPT, [f"lock:{self._sanitize_key(key)}"], [token]
            )
            return _script_applied(result)
        except Exception as e:
            logger.error(f"Failed to release lock (async) for {key}: {e}")
            return False

    def renew_lock(self, key: str, token: str, lock_timeout: int = 30000) -> bool:
        """Extend the lease of ``key`` only while ``token`` still owns it.

        A lock acquired with a TTL becomes reclaimable the moment that TTL
        elapses. Renewal is therefore owner-validated in one atomic script and
        fails closed (returns ``False``) on a token mismatch, an invalid TTL,
        or any backend error: the caller must stop writing and re-acquire
        before continuing long-running cross-node work.
        """
        ttl_ms = _bounded_lock_ttl_ms(lock_timeout)
        if not token or ttl_ms == 0:
            return False
        self._ensure_connected()
        try:
            result = self.eval_lua(
                _RENEW_SCRIPT,
                [f"lock:{self._sanitize_key(key)}"],
                [token, ttl_ms],
            )
            return _script_applied(result)
        except Exception as e:
            logger.error(f"Failed to renew lock for {key}: {e}")
            return False

    async def arenew_lock(
        self, key: str, token: str, lock_timeout: int = 30000
    ) -> bool:
        """Async counterpart of :meth:`renew_lock` (same fail-closed rules)."""
        ttl_ms = _bounded_lock_ttl_ms(lock_timeout)
        if not token or ttl_ms == 0:
            return False
        self._ensure_aconnected()
        try:
            result = await self.aeval_lua(
                _RENEW_SCRIPT,
                [f"lock:{self._sanitize_key(key)}"],
                [token, ttl_ms],
            )
            return _script_applied(result)
        except Exception as e:
            logger.error(f"Failed to renew lock (async) for {key}: {e}")
            return False
