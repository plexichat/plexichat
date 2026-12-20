"""
Avatar storage layer: bounded checksum caches and cache invalidation.

The route keeps its own in-process checksum caches (never refreshed by the
manager) plus Valkey-backed ETag checksums. Both must be cleared on upload or
delete, or clients keep receiving ``304 Not Modified`` for the old avatar.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Any, Optional

from src.api.lru_cache import LRUCache
from src.core.media._file_meta_cache import DEFAULT_FILE_META_CACHE_TTL_SECONDS

from .constants import _CHECKSUM_CACHE_TTL_SEC, _MAX_CHECKSUM_CACHE_ENTRIES

import utils.logger as logger


class _BoundedSvgCache:
    """Small LRU for generated default SVGs and their ETags.

    Default avatars are deterministic in ``(seed, initials)``. Caching the
    rendered markup and its SHA-256 avoids re-entering the avatar manager and
    re-hashing the same template on every request for users/servers without an
    uploaded image.
    """

    def __init__(self, maxsize: int = 1024) -> None:
        self._maxsize = maxsize
        self._data: "OrderedDict[tuple[str, str], tuple[str, str]]" = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: tuple[str, str]) -> Optional[tuple[str, str]]:
        with self._lock:
            value = self._data.get(key)
            if value is not None:
                self._data.move_to_end(key)
            return value

    def set(self, key: tuple[str, str], value: tuple[str, str]) -> None:
        with self._lock:
            self._data[key] = value
            self._data.move_to_end(key)
            while len(self._data) > self._maxsize:
                self._data.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()


class _BoundedChecksumCache:
    """Thread-safe bounded LRU cache with TTL for checksum strings. (M5)"""

    def __init__(
        self,
        maxsize: int = _MAX_CHECKSUM_CACHE_ENTRIES,
        ttl: float = _CHECKSUM_CACHE_TTL_SEC,
    ) -> None:
        self._maxsize = maxsize
        self._ttl = ttl
        self._data: "OrderedDict[int, tuple[str, float]]" = OrderedDict()
        self._lock = threading.Lock()

    def _expired(self, ts: float, now: float) -> bool:
        return (now - ts) > self._ttl

    def _purge_expired(self, now: float) -> None:
        # Oldest-first; stop at first live entry (timestamps are not
        # strictly ordered after LRU touch, so fall back to full scan
        # only when the cache is at/over capacity).
        for key in list(self._data.keys()):
            try:
                _, ts = self._data[key]
            except KeyError:
                continue
            if self._expired(ts, now):
                self._data.pop(key, None)
            if len(self._data) <= self._maxsize:
                # Still scan the head for staleness when small; cheap.
                pass
        # Enforce hard cap (evict oldest first).
        while len(self._data) > self._maxsize:
            self._data.popitem(last=False)

    def get(self, key: int, default: Optional[str] = None) -> Optional[str]:
        now = time.monotonic()
        with self._lock:
            try:
                value, ts = self._data[key]
            except KeyError:
                return default
            if self._expired(ts, now):
                self._data.pop(key, None)
                return default
            self._data.move_to_end(key)
            return value

    def __getitem__(self, key: int) -> Optional[str]:
        result = self.get(key)
        if result is None:
            # Distinguish missing from stored None (we never store None).
            with self._lock:
                if key not in self._data:
                    raise KeyError(key)
        return result

    def __setitem__(self, key: int, value: str) -> None:
        now = time.monotonic()
        with self._lock:
            if key in self._data:
                self._data.pop(key, None)
            self._data[key] = (value, now)
            if len(self._data) > self._maxsize:
                self._purge_expired(now)
                while len(self._data) > self._maxsize:
                    self._data.popitem(last=False)

    def __contains__(self, key: object) -> bool:
        if not isinstance(key, int):
            return False
        now = time.monotonic()
        with self._lock:
            try:
                _, ts = self._data[key]
            except KeyError:
                return False
            if self._expired(ts, now):
                self._data.pop(key, None)
                return False
            return True

    def pop(self, key: int, default: Optional[str] = None) -> Optional[str]:
        with self._lock:
            entry = self._data.pop(key, None)
        if entry is None:
            return default
        return entry[0]

    def clear(self) -> None:
        with self._lock:
            self._data.clear()

    def __len__(self) -> int:
        now = time.monotonic()
        with self._lock:
            self._purge_expired(now)
            return len(self._data)


# Module-level singleton caches: {uid: checksum} and {sid: checksum}.
_avatar_checksum_cache = _BoundedChecksumCache()
_icon_checksum_cache = _BoundedChecksumCache()

# Negative lookups and default-avatar initials are as expensive as a positive
# checksum read (a DB round-trip each) yet repeat on every request for users
# and servers that have never uploaded an image. Keep them in bounded caches
# with the same TTL as the checksum caches; uploads invalidate them eagerly.
_avatar_absent_cache = _BoundedChecksumCache()
_icon_absent_cache = _BoundedChecksumCache()
_user_initials_cache = _BoundedChecksumCache()
_server_initials_cache = _BoundedChecksumCache()
_default_svg_cache = _BoundedSvgCache()

# Resolved, already-validated user avatar payloads keyed by user id. Same
# rationale as ``_icon_payload_cache`` below: without a live Valkey the
# manager re-reads the avatar row from the DB on every single GET even when
# the checksum cache already proved the avatar unchanged; an avatar is
# immutable until an upload/delete (both of which call
# ``_invalidate_user_avatar_cache``), so the validated
# ``(bytes, content_type, checksum)`` triple can be safely reused. This
# removes the binary lookup round-trip from the warm request path.
#
# The TTL is load-bearing for the same reason: this cache is process-local,
# so an upload/delete committed on a peer worker evicts only that worker's
# entry (plus the shared Valkey checksum). The same 30s window as
# ``FileMetaCache`` bounds cross-node staleness; same-node invalidation is
# still immediate.
_user_payload_cache = LRUCache(
    maxsize=256, ttl_seconds=DEFAULT_FILE_META_CACHE_TTL_SECONDS
)

# Resolved, already-validated server icon payloads keyed by server id. Without
# a live Valkey the manager re-reads the icon row from the DB on every single
# GET; an icon is immutable until an upload/delete (both of which call
# ``_invalidate_server_icon_cache``), so the validated
# ``(bytes, content_type, checksum)`` triple can be safely reused. This removes
# the whole checksum + binary lookup round-trip from the warm request path.
#
# The TTL is load-bearing, like the attachment metadata/body caches: this
# cache is process-local, so an upload/delete committed on a peer worker
# evicts only that worker's entry (plus the shared Valkey checksum). Without
# a bound, this worker would keep serving the replaced/deleted icon's bytes
# -- and re-prime the checksum cache with its stale ETag -- indefinitely for
# a hot server the LRU never evicts. The same 30s window as
# ``FileMetaCache`` bounds cross-node staleness; same-node invalidation is
# still immediate.
_icon_payload_cache = LRUCache(
    maxsize=256, ttl_seconds=DEFAULT_FILE_META_CACHE_TTL_SECONDS
)


def _cache_set_checksum(cache: Any, key: int, checksum: str) -> None:
    """Insert into a checksum cache, evicting the oldest entry at the cap."""
    if isinstance(cache, _BoundedChecksumCache):
        cache[key] = checksum
        return
    # Legacy plain-dict path (kept for backwards compatibility / tests).
    if len(cache) >= _MAX_CHECKSUM_CACHE_ENTRIES:
        # Evict the first-inserted entry (dicts preserve insertion order).
        try:
            oldest = next(iter(cache))
            cache.pop(oldest, None)
        except StopIteration:
            pass
    cache[key] = checksum


def _invalidate_user_avatar_cache(user_id: int) -> None:
    """Drop cached avatar state only after the shared checksum is deleted.

    The route keeps its own in-process checksum cache (``_avatar_checksum_cache``)
    which is never refreshed by the manager, and the manager caches the ETag
    checksum in Valkey under ``user_avatar_checksum:{user_id}``. Both must be
    cleared or clients keep receiving ``304 Not Modified`` for the old avatar.

    The authoritative shared delete runs FIRST. A cached GET rehydrates a local
    miss from the Valkey checksum, so popping local state first left a failed
    broker delete with the shared copy still live: the very next request
    rehydrated the stale checksum and served ``304`` for an avatar the caller
    had already invalidated. Local eviction is now conditional on the shared
    delete succeeding (fail closed); with no shared tier to reconcile it stays
    unconditional.
    """
    from src.core.database import invalidate_pattern, valkey_available

    shared_key = f"user_avatar_checksum:{user_id}"
    had_broker = valkey_available()
    try:
        removed = invalidate_pattern(shared_key)
    except Exception as e:  # cache invalidation is best-effort
        logger.debug(
            f"Failed to invalidate user avatar checksum cache for {user_id}: {e}"
        )
        return
    if had_broker and removed == 0:
        # The authoritative delete did not complete, so the shared checksum is
        # still live. Retain local ownership (fail closed) so a retry can
        # reconcile both tiers and no worker rehydrates a stale value.
        logger.debug(
            f"Kept local avatar checksum cache for {user_id}: shared delete failed"
        )
        return

    _avatar_checksum_cache.pop(user_id, None)
    _avatar_absent_cache.pop(user_id, None)
    _user_initials_cache.pop(user_id, None)
    _user_payload_cache.pop(user_id, None)


def _invalidate_server_icon_cache(server_id: int) -> None:
    """Drop server-icon L1 state only after the shared checksum is deleted.

    Mirrors ``_invalidate_user_avatar_cache``: the authoritative Valkey delete
    runs before local eviction, and local state is kept when the delete fails
    so a still-live shared checksum cannot rehydrate a stale icon verdict.
    """
    from src.core.database import invalidate_pattern, valkey_available

    shared_key = f"server_icon_checksum:{server_id}"
    had_broker = valkey_available()
    try:
        removed = invalidate_pattern(shared_key)
    except Exception as e:  # cache invalidation is best-effort
        logger.debug(
            f"Failed to invalidate server icon checksum cache for {server_id}: {e}"
        )
        return
    if had_broker and removed == 0:
        logger.debug(
            f"Kept local icon checksum cache for {server_id}: shared delete failed"
        )
        return

    _icon_checksum_cache.pop(server_id, None)
    _icon_absent_cache.pop(server_id, None)
    _server_initials_cache.pop(server_id, None)
    _icon_payload_cache.pop(server_id, None)


def invalidate_avatar_caches(user_id: int) -> None:
    """Invalidate both the local and Valkey avatar cache for a user."""
    _invalidate_user_avatar_cache(user_id)


def invalidate_icon_caches(server_id: int) -> None:
    """Invalidate both the local and Valkey icon cache for a server."""
    _invalidate_server_icon_cache(server_id)


__all__ = [
    "_BoundedChecksumCache",
    "_BoundedSvgCache",
    "_cache_set_checksum",
    "_avatar_checksum_cache",
    "_icon_checksum_cache",
    "_avatar_absent_cache",
    "_icon_absent_cache",
    "_user_initials_cache",
    "_server_initials_cache",
    "_default_svg_cache",
    "_user_payload_cache",
    "_icon_payload_cache",
    "_invalidate_user_avatar_cache",
    "_invalidate_server_icon_cache",
    "invalidate_avatar_caches",
    "invalidate_icon_caches",
]
