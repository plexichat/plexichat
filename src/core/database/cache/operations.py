"""
Direct cache operations for the cache module.

Provides cache_get, cache_set, cache_delete, invalidate_pattern functions.
"""

from typing import Any, Optional

import utils.logger as logger
from ..valkey_client import (
    get_client,
    is_available,
    ValkeyOperationError,
)
from .base import (
    mem_cache_get,
    mem_cache_set,
    mem_cache_delete,
    default_cache_ttl,
)
from .serialization import ensure_serializable, reconstruct_object
from .decorators import (
    clear_flight_for_key,
    clear_local_and_bump,
    get_cache_stats,
)

# A single privilege/tenant invalidation can match a very large keyspace
# (e.g. ``has_perm:*`` across every member of a large server). Passing all of
# those keys to one ``DEL`` builds a giant command and blocks the shared
# backend for the whole batch. Delete in bounded chunks instead: the net set
# of removed keys and the returned count are identical, but no single command
# can monopolise the Valkey event loop.
_INVALIDATE_DELETE_BATCH = 500

# ``invalidate_pattern`` issues ``KEYS <pattern>`` against the shared Valkey,
# which is O(keyspace).  Every in-tree caller passes a namespaced prefix
# (``token_verify:*``, ``api_version*``, ``*messages_api:*``, ...); a bare
# ``*``, an empty string, or a namespace-free pattern would scan the whole
# database and block the event loop.  Refuse such patterns before doing any
# work.  A "namespace" here means at least one literal character that is not
# a glob wildcard or a separator, so underscore-prefixed namespaces such as
# ``api_version*`` remain valid.
_MIN_INVALIDATE_PATTERN_LEN = 3


class UnsafeCachePatternError(ValueError):
    """Raised when a cache invalidation pattern is too broad to run safely."""


def _validate_invalidate_pattern(pattern: str) -> None:
    """Fail closed on empty, namespace-free, or too-short patterns."""
    if not isinstance(pattern, str):
        raise UnsafeCachePatternError("invalidation pattern must be a string")
    if len(pattern) < _MIN_INVALIDATE_PATTERN_LEN:
        raise UnsafeCachePatternError(
            f"invalidation pattern too short: {pattern!r}"
        )
    if not any(c not in "*?:" for c in pattern):
        raise UnsafeCachePatternError(
            f"invalidation pattern has no namespace: {pattern!r}"
        )


def cache_get(key: str) -> Optional[Any]:
    """Get a value from cache, falling back to in-memory cache."""
    stats = get_cache_stats()
    client = get_client()
    if client and is_available():
        try:
            value = client.get_json(key)
            if value is not None:
                stats["hits"] += 1
                logger.debug(f"Cache GET HIT: {key}")
                return reconstruct_object(value)
            else:
                stats["misses"] += 1
                logger.debug(f"Cache GET MISS: {key}")
                # Fall through to the memory tier: a ``cache_set`` may have
                # only reached memory (Valkey write failed or was skipped),
                # so the L1 copy must still be served.
        except ValkeyOperationError as e:
            stats["errors"] += 1
            logger.warning(f"Cache GET failed for {key}: {e}")
    return mem_cache_get(key)


def cache_set(key: str, value: Any, ttl: Optional[int] = None) -> bool:
    """Set a value in cache, falling back to in-memory cache."""
    client = get_client()
    cache_ttl = ttl if ttl is not None else default_cache_ttl()
    stored = False
    if client and is_available():
        try:
            serializable_value = ensure_serializable(value)
            client.set_json(key, serializable_value, ttl=cache_ttl)
            logger.debug(f"Cache SET: {key} (ttl={cache_ttl})")
            stored = True
        except ValkeyOperationError as e:
            stats = get_cache_stats()
            stats["errors"] += 1
            logger.warning(f"Cache SET failed for {key}: {e}")
    if not stored:
        # Always keep a local copy: this is the offline/fallback tier and the
        # local L1 behind a healthy Valkey, so a subsequent cache_get serves
        # from memory even if Valkey goes down right after the write.
        mem_cache_set(key, value, cache_ttl)
        return True
    return stored


def cache_delete(key: str) -> bool:
    """Delete a value from cache, falling back to in-memory cache."""
    client = get_client()
    deleted = False
    if client and is_available():
        try:
            client.delete(key)
            logger.debug(f"Cache DELETE: {key}")
            deleted = True
        except ValkeyOperationError as e:
            stats = get_cache_stats()
            stats["errors"] += 1
            logger.warning(f"Cache DELETE failed for {key}: {e}")
    if mem_cache_delete(key):
        deleted = True
    # Drop coalescing/SWR state and bump the generation so any refresh that
    # started before this delete discards its stale write.
    clear_flight_for_key(key)
    return deleted


def invalidate_cached(key: str) -> bool:
    """Invalidate a cached value (alias for cache_delete)."""
    return cache_delete(key)


def cache_get_many(keys):
    """Bulk-fetch many cache keys in a single round-trip when possible.

    ``N+1 FIX``: callers that previously did ``for k in keys: cache_get(k)``
    can use this to issue a single Valkey MGET (cheap), or fall back to
    looping through ``cache_get`` (the in-memory cache path also returns
    directly without a per-key round-trip to Valkey, so the loop is
    cheap on the fallback path). Returns ``{key: value}``; missing
    keys are absent (callers should use ``.get(k)`` semantics).

    Empty input -> ``{}`` (no round-trip).
    """
    if not keys:
        return {}
    out = {}
    client = get_client()
    if client and is_available() and hasattr(client, "mget_json"):
        try:
            bulk = (
                client.mget_json(list(keys)) or {}
            )  # mget_json is duck-typed on the underlying client
            for k in keys:
                v = bulk.get(k)
                if v is not None:
                    out[k] = reconstruct_object(v)
            return out
        except ValkeyOperationError as exc:
            logger.warning(f"Cache GET_MANY failed (falling back): {exc}")
    # Fallback path: loop through cache_get (uses mem tier or
    # individual Valkey GETs).  Acceptable because callers using
    # this helper have already collapsed an N+1 pattern in their
    # own code; the upstream speedup is what we care about.
    for k in keys:
        v = cache_get(k)
        if v is not None:
            out[k] = v
    return out


def _invalidate_pattern_unchecked(pattern: str) -> int:
    """Perform KEYS-based invalidation without pattern validation."""
    mem_count = clear_local_and_bump(pattern)

    client = get_client()
    if not client or not is_available():
        return mem_count

    try:
        keys = client.keys(pattern)
        if keys:
            count = 0
            for start in range(0, len(keys), _INVALIDATE_DELETE_BATCH):
                count += int(
                    client.delete(*keys[start : start + _INVALIDATE_DELETE_BATCH])
                )
            logger.debug(
                f"Cache INVALIDATE pattern '{pattern}': {count} keys from Valkey, {mem_count} from Memory"
            )
            return count + mem_count
        return mem_count
    except ValkeyOperationError as e:
        stats = get_cache_stats()
        stats["errors"] += 1
        logger.warning(f"Cache INVALIDATE pattern failed for {pattern}: {e}")
        return mem_count


def invalidate_pattern(pattern: str, *, _allow_full_keyspace: bool = False) -> int:
    """Invalidate all cache keys matching a namespaced pattern.

    ``pattern`` must be namespaced: a bare ``*``, an empty string, or a
    namespace-free pattern is rejected with :class:`UnsafeCachePatternError`
    before any Valkey ``KEYS`` command is issued.  The private
    ``_allow_full_keyspace`` opt-in exists only for the deliberate break-glass
    call sites that must flush the entire keyspace (e.g. a KEK rotation); it
    is not used by normal invalidation.
    """
    if not _allow_full_keyspace:
        _validate_invalidate_pattern(pattern)
    return _invalidate_pattern_unchecked(pattern)
