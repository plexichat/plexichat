"""Shared config epoch for cross-worker / cross-node config propagation.

A ``ConfigLoader`` memoizes its config document in-process. Versioning that
memo on the local file's mtime alone covers workers that share one file, but
a config change committed on another node (or through a different file copy)
leaves every other worker serving the old document indefinitely. Writers
bump this monotonic counter after a config change; readers fold it into the
version they check and reload from source when it moves.

The backend is pluggable so tests can inject an in-memory counter. Production
uses a Valkey ``INCR`` and degrades to local-only increments when Valkey is
unavailable. A failure never widens policy: a read error keeps the last known
value (the previous local-only behaviour), and a failed reload raises instead
of caching a stale verdict.
"""

from __future__ import annotations

import threading
import time
from typing import Any, Optional

EPOCH_KEY = "plexichat:config:epoch"
_MIRROR_TTL_SECONDS = 0.25


class _ValkeyConfigEpochBackend:
    """Increment/read the shared counter in Valkey (best effort)."""

    def bump(self) -> Optional[int]:
        from src.core.database import get_valkey_client, valkey_available

        if not valkey_available():
            return None
        return int(get_valkey_client().incr(EPOCH_KEY))

    def read(self) -> Optional[int]:
        from src.core.database import get_valkey_client, valkey_available

        if not valkey_available():
            return None
        return int(get_valkey_client().get(EPOCH_KEY) or 0)


class SharedConfigEpoch:
    """Monotonic config-change counter with a short-lived local mirror."""

    def __init__(
        self,
        backend: Optional[Any] = None,
        *,
        ttl_seconds: float = _MIRROR_TTL_SECONDS,
        clock: Optional[Any] = None,
    ) -> None:
        self._backend = (
            backend if backend is not None else _ValkeyConfigEpochBackend()
        )
        self._ttl = float(ttl_seconds)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._shared = 0
        self._local = 0
        self._checked_at: Optional[float] = None

    def bump(self) -> int:
        """Advance the counter after a config change; return the new version."""
        try:
            value = self._backend.bump()
        except Exception:
            value = None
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
            self._checked_at = self._clock()
            return self._shared + self._local

    def version(self) -> int:
        """Current version (shared counter plus local increments)."""
        now = self._clock()
        with self._lock:
            if (
                self._checked_at is not None
                and (now - self._checked_at) < self._ttl
            ):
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
    "SharedConfigEpoch",
    "bump_config_epoch",
    "get_config_epoch",
]
