"""Shared config epoch for cross-worker / cross-node config propagation.

A ``ConfigLoader`` memoizes its config document in-process. Versioning that
memo on the local file's mtime alone covers workers that share one file, but
a config change committed on another node (or through a different file copy)
leaves every other worker serving the old document indefinitely. Writers
bump this monotonic counter after a config change; readers fold it into the
version they check and reload from source when it moves.

The backend is pluggable so tests can inject an in-memory counter. Production
uses a Valkey ``INCR``; when Valkey is unavailable the backend reports no
shared value and the counter degrades to local-only increments (the accepted
single-instance behaviour). A failed *broadcast* is different: the backend
raising means the new epoch never reached sibling workers, so ``bump()`` raises
``ConfigEpochBroadcastError`` rather than returning a locally-advanced version
that would let a writer report success while peers stay stale. A read error
keeps the last known value, and a failed reload raises instead of caching a
stale verdict.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Optional

EPOCH_KEY = "plexichat:config:epoch"
# Pub/sub channel a writer publishes to after bumping, so peers reload on the
# event instead of waiting for their next throttled stat poll.
EPOCH_CHANNEL = "plexichat:config:epoch:changed"
_MIRROR_TTL_SECONDS = 0.25


class ConfigEpochBroadcastError(RuntimeError):
    """A config change could not be published to sibling workers.

    Raised when the shared-epoch backend fails while bumping. Returning a
    locally-advanced version in that case would let ``ConfigLoader.set()``
    report a successful write while every other worker kept serving the old
    document until its own file copy changed.
    """


class _ValkeyConfigEpochBackend:
    """Increment/read the shared counter in Valkey (best effort)."""

    def bump(self) -> Optional[int]:
        from src.core.database import get_valkey_client, valkey_available

        if not valkey_available():
            return None
        client = get_valkey_client()
        if client is None:
            return None
        value = int(client.incr(EPOCH_KEY))
        # Best-effort wake-up: a publish failure must not fail the bump (the
        # counter still advanced, so pollers converge), but peers that are
        # listening reload immediately.
        try:
            client.publish(EPOCH_CHANNEL, str(value))
        except Exception:
            pass
        return value

    def read(self) -> Optional[int]:
        from src.core.database import get_valkey_client, valkey_available

        if not valkey_available():
            return None
        client = get_valkey_client()
        if client is None:
            return None
        return int(client.get(EPOCH_KEY) or 0)


class SharedConfigEpoch:
    """Monotonic config-change counter with a short-lived local mirror."""

    def __init__(
        self,
        backend: Optional[Any] = None,
        *,
        ttl_seconds: float = _MIRROR_TTL_SECONDS,
        clock: Optional[Any] = None,
    ) -> None:
        self._backend = backend if backend is not None else _ValkeyConfigEpochBackend()
        self._ttl = float(ttl_seconds)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._shared = 0
        self._local = 0
        self._checked_at: Optional[float] = None
        # Fail-closed read status: True until a broker read raises.
        self._read_failed = False

    def bump(self) -> int:
        """Advance the counter after a config change; return the new version.

        Fail closed on a broadcast error: a backend exception means the epoch
        never reached the shared bus, so sibling workers would keep serving the
        old config. The caller must learn about that instead of receiving a
        locally-advanced version that looks like a successful propagation. A
        backend that reports "unavailable" (returns ``None``) remains the
        single-instance, local-only degradation; it is not a publish error.
        """
        try:
            value = self._backend.bump()
        except Exception as exc:
            raise ConfigEpochBroadcastError(
                "Config change could not be broadcast to sibling workers"
            ) from exc
        with self._lock:
            # Monotonic guard: a shared counter that reports an older epoch
            # than one already observed (Valkey restart/FLUSHDB, a stale
            # replica read) must never be adopted. Doing so would move
            # ``version()`` backwards, letting a worker treat a stale document
            # as fresh and re-apply old config. Fail closed by keeping the
            # high-water mark; local increments still move the version forward.
            if value is not None and int(value) > self._shared:
                self._shared = int(value)
            # Always advance locally so same-process readers observe the change
            # even when the shared backend is unavailable.
            self._local += 1
            # A successful bump means the shared bus is reachable.
            self._read_failed = False
            self._checked_at = self._clock()
            return self._shared + self._local

    def version(self) -> int:
        """Current version (shared counter plus local increments)."""
        now = self._clock()
        with self._lock:
            if self._checked_at is not None and (now - self._checked_at) < self._ttl:
                return self._shared + self._local
        try:
            value = self._backend.read()
        except Exception:
            value = None
        with self._lock:
            if value is not None and int(value) > self._shared:
                self._shared = int(value)
            self._checked_at = now
            return self._shared + self._local

    def version_fail_closed(self) -> Optional[int]:
        """Current version, or ``None`` when the shared store could not be read.

        Mirrors :meth:`version` (same short local mirror, so the broker is read
        at most once per window), but a broker exception is surfaced instead of
        degrading to the last known value. Callers that memoize config-derived
        values can then refuse to serve a warm value that may be stale on every
        other worker (fail closed). A backend that reports "unavailable"
        (``None``) is the accepted single-instance degradation, not a failure.
        """
        now = self._clock()
        with self._lock:
            if self._checked_at is not None and (now - self._checked_at) < self._ttl:
                return None if self._read_failed else self._shared + self._local
        try:
            value = self._backend.read()
        except Exception:
            with self._lock:
                self._read_failed = True
                self._checked_at = now
            return None
        with self._lock:
            self._read_failed = False
            if value is not None and int(value) > self._shared:
                self._shared = int(value)
            self._checked_at = now
            return self._shared + self._local


_config_epoch: Optional[SharedConfigEpoch] = None


def get_config_epoch() -> SharedConfigEpoch:
    """Process-wide shared config epoch, created lazily."""
    global _config_epoch
    if _config_epoch is None:
        _config_epoch = SharedConfigEpoch()
    return _config_epoch


def bump_config_epoch() -> int:
    """Signal a config change made on this node (admin write / file edit)."""
    return get_config_epoch().bump()


__all__ = [
    "EPOCH_KEY",
    "ConfigEpochBroadcastError",
    "SharedConfigEpoch",
    "bump_config_epoch",
    "get_config_epoch",
]
