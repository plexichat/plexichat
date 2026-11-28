import asyncio
import importlib
import random
import secrets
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
                expiry=ExpirySet(ExpiryType.MILLSEC, lock_timeout),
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

        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        attempt = 0
        while loop.time() < deadline:
            result = await aclient.set(
                full_key,
                lock_token,
                conditional_set=ConditionalChange.ONLY_IF_DOES_NOT_EXIST,
                expiry=ExpirySet(ExpiryType.MILLSEC, lock_timeout),
            )
            if result is not None:
                return lock_token
            await asyncio.sleep(_retry_delay(attempt))
            attempt += 1
        return None

    def release_lock(self, key: str, token: str) -> bool:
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
            return bool(result)
        except Exception as e:
            logger.error(f"Failed to release lock for {key}: {e}")
            return False

    async def arelease_lock(self, key: str, token: str) -> bool:
        self._ensure_aconnected()

        try:
            result = await self.aeval_lua(
                _RELEASE_SCRIPT, [f"lock:{self._sanitize_key(key)}"], [token]
            )
            return bool(result)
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
            return bool(result)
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
            return bool(result)
        except Exception as e:
            logger.error(f"Failed to renew lock (async) for {key}: {e}")
            return False
