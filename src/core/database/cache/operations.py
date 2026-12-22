"""
Direct cache operations for the cache module.

Provides cache_get, cache_set, cache_delete, invalidate_pattern functions.
"""

import json
import os
import threading
from bisect import bisect_left, insort
from typing import Any, Optional

import utils.logger as logger
from ..valkey_client import (
    get_client,
    is_available,
    ValkeyOperationError,
)
from ..valkey_client.base import EnhancedJSONEncoder
from .base import (
    _matching_keys,
    mem_cache_get,
    mem_cache_set,
    mem_cache_delete,
    default_cache_ttl,
)
from .serialization import ensure_serializable, reconstruct_object
from .decorators import (
    bump_generation_and_clear_flights,
    clear_flight_for_key,
    clear_local_and_bump,
    clear_local_pattern,
    decode_cached_value,
    get_cache_stats,
    validate_cached_value,
)

# A single privilege/tenant invalidation can match a very large keyspace
# (e.g. ``has_perm:*`` across every member of a large server). Passing all of
# those keys to one ``DEL`` builds a giant command and blocks the shared
# backend for the whole batch. Delete in bounded chunks instead: the net set
# of removed keys and the returned count are identical, but no single command
# can monopolise the Valkey event loop.
_INVALIDATE_DELETE_BATCH = 500

# MGET is the read twin of the invalidation DEL above: callers hand this
# helper id-derived key lists (bulk presence, blocked-id hydration,
# recent-message enrichment) with no size limit of their own. Slice the
# read at the same 500-key budget so one large request cannot build an
# oversized command on the shared broker. Normal pages still pay one
# round trip; only large fan-outs are split.
_MGET_BATCH = 500
# ``invalidate_pattern`` resolves its pattern with a SCAN of the shared
# Valkey keyspace, which is O(keyspace).  Every in-tree caller passes a
# namespaced prefix (``token_verify:*``, ``api_version*``,
# ``*messages_api:*``, ...); a bare ``*``, an empty string, or a
# namespace-free pattern would scan the whole database and block the event
# loop.  Refuse such patterns before doing any work.  A "namespace" here means
# at least one literal character that is not a glob wildcard or a separator,
# so underscore-prefixed namespaces such as ``api_version*`` remain valid.
_MIN_INVALIDATE_PATTERN_LEN = 3

# Valkey glob syntax: ``*``, ``?`` and ``[...]`` are wildcards and ``\``
# escapes the next character. A pattern carrying none of them can only match
# itself, so invalidation can DEL that one key instead of walking the whole
# shared keyspace to find it.
_VALKEY_GLOB_CHARS = frozenset("*?[\\")

# Every cache key is sanitized on write: printable text, at most this many
# characters (see ``valkey_client.base._sanitize_key``). An exact pattern that
# is longer, or that carries control characters, does not round-trip through
# that sanitization, so it must keep the scan-based path: the later DEL would
# truncate it and could remove a *different* key sharing the first 512 chars.
_MAX_CACHE_KEY_LEN = 512

# --- Cross-worker provenance for the local tier -----------------------------
# A sibling worker's invalidation deletes the shared copy and *its own* local
# copy; it cannot touch this process's L1. ``cache_get`` used to fall through
# to L1 on EVERY shared miss, so an entry this worker had written to (or read
# from) Valkey kept being served here after a sibling invalidated it -- up to
# the L1 TTL -- even though the healthy shared tier definitively said the key
# was gone. Track which keys are known shared-backed (a successful
# ``cache_set`` or a shared hit on this worker): for those, a definitive
# shared miss is an invalidation by another worker (or shared expiry), so the
# L1 copy is evicted and ``None`` returned. Keys with NO provenance record
# (written only to L1 by direct ``mem_cache_set`` callers, or by a
# ``cache_set`` whose shared write failed/was skipped) keep the legacy
# fall-through: that write never reached the shared tier, so a shared miss
# says nothing about it. The registry is FIFO-capped like the L1 tier;
# evicting the oldest mark merely reverts that key to the legacy fall-through.
_shared_backed_keys: dict = {}
_shared_backed_lock = threading.Lock()
_SHARED_BACKED_MAX_KEYS = 4096

# Namespace-bucket index over ``_shared_backed_keys``, keyed by the first
# ``:``-separated segment. Every production mutation path maintains it
# (``_mark_shared_backed`` / ``_clear_shared_backed`` /
# ``_clear_shared_backed_pattern`` below, FIFO eviction included), so a
# pattern whose literal prefix names (or prefixes) a namespace can match
# against that bucket alone instead of scanning all up-to-4096 provenance
# entries under the lock on every invalidation -- the common no-match
# namespace invalidation (several per message send) becomes an O(1) bucket
# miss. ``_shared_backed_index_total`` counts indexed entries; a pattern
# clear whose count disagrees with the registry size (white-box tests that
# ``clear()``/insert the dict directly) rebuilds the index first, and keys
# added only by direct dict insertion are then indexed correctly too.
# Leading-wildcard patterns have no literal first segment to bucket by and
# keep the full ``_matching_keys`` scan, as do non-identity-normcase
# platforms (case-folded matching would make raw first segments unsound).
_shared_backed_prefix_index: dict = {}
# Sorted names of ``_shared_backed_prefix_index``. A colon-free literal
# prefix (``prea*``, ``access_token_required*``) unions every bucket it
# prefixes; in sorted order those names are contiguous, so a bisect +
# short forward walk enumerates only the matching buckets instead of
# scanning every namespace name on every such clear (a no-match
# colon-free clear used to pay that full name scan under the lock).
_shared_backed_prefix_names_sorted: list = []
# Mirror index keyed by the LAST ``:``-separated segment. Leading-wildcard
# patterns (``*:TokenInfo:42``, ``*user:1999``) have no literal first
# segment, so the prefix index cannot narrow them and they used to scan
# every provenance entry; when such a pattern ends in a literal
# ``:<segment>`` tail, every match carries that exact last segment, so the
# suffix bucket is likewise a superset decided by ``_matching_keys``.
_shared_backed_suffix_index: dict = {}
_shared_backed_index_total = 0
_IDENTITY_NORMCASE = os.path.normcase("AaZz09") == "AaZz09"
_GLOB_META_CHARS = ("*", "?", "[")


def _shared_backed_bucket(key: Any) -> str:
    text = key if isinstance(key, str) else str(key)
    return text.partition(":")[0]


def _shared_backed_suffix(key: Any) -> str:
    text = key if isinstance(key, str) else str(key)
    return text.rpartition(":")[2]


def _index_add_shared_backed_locked(key: Any) -> None:
    global _shared_backed_index_total

    bucket_name = _shared_backed_bucket(key)
    bucket = _shared_backed_prefix_index.get(bucket_name)
    if bucket is None:
        bucket = set()
        _shared_backed_prefix_index[bucket_name] = bucket
        insort(_shared_backed_prefix_names_sorted, bucket_name)
    if key not in bucket:
        bucket.add(key)
        _shared_backed_index_total += 1
    _shared_backed_suffix_index.setdefault(_shared_backed_suffix(key), set()).add(key)


def _index_discard_shared_backed_locked(key: Any) -> None:
    global _shared_backed_index_total

    bucket_name = _shared_backed_bucket(key)
    bucket = _shared_backed_prefix_index.get(bucket_name)
    if bucket is not None and key in bucket:
        bucket.discard(key)
        _shared_backed_index_total -= 1
        if not bucket:
            del _shared_backed_prefix_index[bucket_name]
            names = _shared_backed_prefix_names_sorted
            at = bisect_left(names, bucket_name)
            if at < len(names) and names[at] == bucket_name:
                del names[at]
    suffix_name = _shared_backed_suffix(key)
    suffix_bucket = _shared_backed_suffix_index.get(suffix_name)
    if suffix_bucket is not None and key in suffix_bucket:
        suffix_bucket.discard(key)
        if not suffix_bucket:
            del _shared_backed_suffix_index[suffix_name]


def _rebuild_shared_backed_index_locked() -> None:
    global _shared_backed_index_total

    _shared_backed_prefix_index.clear()
    _shared_backed_prefix_names_sorted.clear()
    _shared_backed_suffix_index.clear()
    _shared_backed_index_total = 0
    for key in _shared_backed_keys:
        _index_add_shared_backed_locked(key)


def _shared_backed_prefix_buckets(first_segment: str):
    """Buckets whose namespace name starts with ``first_segment``.

    Matching names are contiguous in the sorted name list, so this walks
    only them (plus the first non-matching name past the range) instead of
    scanning every namespace name. Buckets are yielded live; callers must
    finish consuming before mutating the index (pattern clears do, via the
    materialised candidate list).
    """
    names = _shared_backed_prefix_names_sorted
    index = bisect_left(names, first_segment)
    while index < len(names):
        name = names[index]
        if not name.startswith(first_segment):
            break
        bucket = _shared_backed_prefix_index.get(name)
        if bucket:
            yield bucket
        index += 1


def _literal_suffix_last_segment(pattern: str):
    """Exact last ``:`` segment every match of ``pattern`` must carry.

    Only a literal tail after the last ``*``/``?`` qualifies: it is
    truncated past any ``[...]`` group (whose body is alternation, not
    literal text, and may itself contain ``:``), and the segment after its
    last ``:`` must be non-empty and meta-free. Anything else (no tail, no
    ``:``, an unterminated class) returns ``None`` and the caller keeps the
    full scan. Soundness only requires the segment to be literal: every
    matching key ends with that tail, hence with that last segment.
    """
    last_meta = max(pattern.rfind("*"), pattern.rfind("?"))
    if last_meta < 0:
        return None
    tail = pattern[last_meta + 1 :]
    if not tail:
        return None
    if "[" in tail:
        tail = tail.rsplit("]", 1)[-1] if "]" in tail else ""
        if not tail:
            return None
    if "[" in tail or "]" in tail or ":" not in tail:
        return None
    return tail.rpartition(":")[2] or None


def _mark_shared_backed(key: str) -> None:
    with _shared_backed_lock:
        _shared_backed_keys.pop(key, None)
        _shared_backed_keys[key] = None
        _index_add_shared_backed_locked(key)
        while len(_shared_backed_keys) > _SHARED_BACKED_MAX_KEYS:
            oldest = next(iter(_shared_backed_keys))
            _shared_backed_keys.pop(oldest, None)
            _index_discard_shared_backed_locked(oldest)


def _clear_shared_backed(key: str) -> None:
    with _shared_backed_lock:
        _shared_backed_keys.pop(key, None)
        _index_discard_shared_backed_locked(key)


def _is_shared_backed(key: str) -> bool:
    with _shared_backed_lock:
        return key in _shared_backed_keys


def _clear_shared_backed_pattern(pattern: str) -> None:
    """Drop shared-backed provenance for ``pattern`` under the lock.

    Reuses the mem tier's single-pass matcher (:func:`base._matching_keys`)
    instead of a per-key ``fnmatch.fnmatch`` over every provenance entry
    (up to ``_SHARED_BACKED_MAX_KEYS`` keys, regex + normcase + translate
    lookup each) on every pattern invalidation. Star-only globs match via
    C-level ``startswith``/``endswith``/``in`` and exact patterns stay O(1)
    dict lookups, so the lock is held for a fraction of the old scan; the
    matched set is unchanged.

    On top of that, a pattern with a literal first namespace segment only
    match-tests that segment's bucket in ``_shared_backed_prefix_index``
    (a superset of the matches; ``_matching_keys`` still decides exact
    membership), so namespaced clears -- and especially no-match ones --
    no longer scan the whole registry. Leading-wildcard patterns whose
    literal tail ends in a ``:<segment>`` (``*:TokenInfo:42``) likewise
    match-test only that last segment's bucket in
    ``_shared_backed_suffix_index``; all other non-identity-normcase
    platforms keep the full scan. When both buckets are derivable
    (``user_api:*:TokenInfo:42``, or a colon-free literal prefix such as
    ``pres*:*:42`` whose prefix union spans whole namespaces), the smaller
    one is match-tested: the namespace bucket can hold thousands of keys
    while the trailing segment's bucket holds only that user's handful
    (or none), and either bucket is a superset of the matches, so the
    matched set is unchanged.
    """
    global _shared_backed_index_total

    with _shared_backed_lock:
        if _shared_backed_index_total != len(_shared_backed_keys) or len(
            _shared_backed_prefix_names_sorted
        ) != len(_shared_backed_prefix_index):
            _rebuild_shared_backed_index_locked()
        if (
            _IDENTITY_NORMCASE
            and isinstance(pattern, str)
            and not any(c in pattern for c in _GLOB_META_CHARS)
        ):
            # Exact key: one pop, no matcher call at all.
            _shared_backed_keys.pop(pattern, None)
            _index_discard_shared_backed_locked(pattern)
            return
        if (
            _IDENTITY_NORMCASE
            and isinstance(pattern, str)
            and pattern
            and not pattern.strip("*")
        ):
            # All-stars glob matches every key: clear both structures in
            # C instead of match-testing and discarding entry by entry.
            _shared_backed_keys.clear()
            _shared_backed_prefix_index.clear()
            _shared_backed_prefix_names_sorted.clear()
            _shared_backed_suffix_index.clear()
            _shared_backed_index_total = 0
            return
        candidates = None
        if _IDENTITY_NORMCASE and isinstance(pattern, str):
            literal_end = len(pattern)
            for char in _GLOB_META_CHARS:
                idx = pattern.find(char)
                if idx != -1:
                    literal_end = min(literal_end, idx)
            literal = pattern[:literal_end]
            if literal:
                if ":" in literal:
                    bucket = _shared_backed_prefix_index.get(literal.partition(":")[0])
                    # The suffix bucket is an equally sound superset when
                    # the literal tail ends in a ``:<segment>``; prefer it
                    # when smaller (a missing bucket counts as empty), so a
                    # per-user clear against a hot namespace match-tests
                    # only that segment's handful of keys -- or none.
                    # Compared by size before copying either bucket.
                    last_segment = _literal_suffix_last_segment(pattern)
                    suffix_bucket = (
                        _shared_backed_suffix_index.get(last_segment)
                        if last_segment is not None
                        else None
                    )
                    if last_segment is not None and (
                        suffix_bucket is None
                        or len(suffix_bucket) < (len(bucket) if bucket else 0)
                    ):
                        candidates = list(suffix_bucket) if suffix_bucket else []
                    else:
                        candidates = list(bucket) if bucket else []
                else:
                    first_segment = literal
                    # Same smaller-bucket choice as the colon branch above:
                    # a colon-free literal prefix (``pres*:*:42``) unions
                    # every namespace bucket it prefixes, which can dwarf
                    # the literal-tail suffix bucket. Probe the suffix
                    # bucket first: when it is derivable but missing, no
                    # key can match, so the prefix union (a scan over every
                    # namespace name) is skipped entirely -- the
                    # suffix-empty no-match stays O(1) like the colon
                    # branch. Otherwise compare sizes (over bucket names
                    # only, without materialising the union) before copying
                    # either candidate set.
                    last_segment = _literal_suffix_last_segment(pattern)
                    suffix_bucket = (
                        _shared_backed_suffix_index.get(last_segment)
                        if last_segment is not None
                        else None
                    )
                    if last_segment is not None and not suffix_bucket:
                        candidates = []
                    else:
                        # Count the prefix union only up to the suffix
                        # size: once it exceeds it the suffix bucket wins
                        # regardless of the remaining namespaces, so a
                        # per-user clear (tiny suffix bucket) stops after
                        # the first matching buckets instead of scanning
                        # every namespace name. Retain the matched bucket
                        # objects (not their keys) during the count so a
                        # prefix win flattens them without rescanning every
                        # namespace name, and a suffix win discards only
                        # bucket references, never copied keys.
                        if last_segment is None:
                            candidates = [
                                key
                                for bucket in _shared_backed_prefix_buckets(
                                    first_segment
                                )
                                for key in bucket
                            ]
                        else:
                            suffix_len = len(suffix_bucket) if suffix_bucket else 0
                            prefix_total = 0
                            prefix_buckets = []
                            for bucket in _shared_backed_prefix_buckets(first_segment):
                                prefix_buckets.append(bucket)
                                prefix_total += len(bucket)
                                if prefix_total > suffix_len:
                                    break
                            if prefix_total > suffix_len:
                                candidates = (
                                    list(suffix_bucket) if suffix_bucket else []
                                )
                            else:
                                candidates = [
                                    key for bucket in prefix_buckets for key in bucket
                                ]
        if candidates is None and _IDENTITY_NORMCASE and isinstance(pattern, str):
            last_segment = _literal_suffix_last_segment(pattern)
            if last_segment is not None:
                bucket = _shared_backed_suffix_index.get(last_segment)
                candidates = list(bucket) if bucket else []
        if candidates is not None and not candidates:
            # No bucket for the literal namespace: nothing can match, and
            # the pattern string itself is not a registered key either.
            _shared_backed_keys.pop(pattern, None)
            _index_discard_shared_backed_locked(pattern)
            return
        matched_from = candidates if candidates is not None else _shared_backed_keys
        for key in _matching_keys(matched_from, pattern):
            _shared_backed_keys.pop(key, None)
            _index_discard_shared_backed_locked(key)
        _shared_backed_keys.pop(pattern, None)
        _index_discard_shared_backed_locked(pattern)


def _is_exact_key_pattern(pattern: str) -> bool:
    """True when ``pattern`` names at most one key (no glob syntax).

    Exact patterns are extremely common (per-user, per-server, per-session
    keys). Resolving them with SCAN walks the entire keyspace on every
    invalidation -- O(global keyspace) broker round trips per call on every
    worker -- and SCAN's weak consistency can miss a key a sibling worker
    wrote after the cursor passed its slot. A direct DEL is O(1) server-side
    and always sees the key's current state.
    """
    if any(c in _VALKEY_GLOB_CHARS for c in pattern):
        return False
    return pattern.isprintable() and len(pattern) <= _MAX_CACHE_KEY_LEN


class UnsafeCachePatternError(ValueError):
    """Raised when a cache invalidation pattern is too broad to run safely."""


def _validate_invalidate_pattern(pattern: str) -> None:
    """Fail closed on empty, namespace-free, or too-short patterns."""
    if not isinstance(pattern, str):
        raise UnsafeCachePatternError("invalidation pattern must be a string")
    if len(pattern) < _MIN_INVALIDATE_PATTERN_LEN:
        raise UnsafeCachePatternError(f"invalidation pattern too short: {pattern!r}")
    if not any(c not in "*?:" for c in pattern):
        raise UnsafeCachePatternError(
            f"invalidation pattern has no namespace: {pattern!r}"
        )


def cache_get(key: str) -> Optional[Any]:
    """Get a value from cache, falling back to in-memory cache.

    The shared tier is peer-writable: raw text is decoded through the bounded,
    fail-closed decoder before ``reconstruct_object`` so an oversized or
    deeply nested document from another worker is a miss, not unbounded work.
    """
    stats = get_cache_stats()
    shared_miss = False
    client = get_client()
    if client and is_available():
        try:
            # Prefer the raw GET so the byte ceiling is applied BEFORE
            # json.loads; fall back to get_json for clients exposing only the
            # higher-level helper. The shared tier is written by any peer, so
            # nothing from it may reach reconstruct_object or local state
            # until it passes the bounded, fail-closed decoder.
            if hasattr(client, "get"):
                # Raw text/bytes from GET: parse once under the byte ceiling.
                # A None here is a definitive miss: get_json reads through
                # get() on the real client, so calling it afterwards would
                # issue a second identical GET for every miss.
                raw = client.get(key)
                had_value = raw is not None
                bounded = decode_cached_value(raw) if had_value else None
            else:
                # get_json already decoded the canonical object: only check
                # its shape, never json.loads a decoded string value again.
                decoded = client.get_json(key)
                had_value = decoded is not None
                bounded = validate_cached_value(decoded) if had_value else None
            if bounded is not None:
                stats["hits"] += 1
                _mark_shared_backed(key)
                logger.debug(f"Cache GET HIT: {key}")
                return reconstruct_object(bounded)
            if had_value:
                # A value existed but violated the bounds: count it as an
                # error and fall through to the local tier (fail closed).
                stats["errors"] += 1
                logger.warning(
                    f"Rejected oversized/malformed shared cache value for {key}"
                )
            else:
                stats["misses"] += 1
                shared_miss = True
                logger.debug(f"Cache GET MISS: {key}")
                # Fall through to the memory tier: a ``cache_set`` may have
                # only reached memory (Valkey write failed or was skipped),
                # so the L1 copy must still be served -- unless this key is
                # known shared-backed (see ``_shared_backed_keys``), in which
                # case a definitive shared miss means a sibling worker
                # invalidated/expired it and the L1 copy is stale.
        except ValkeyOperationError as e:
            stats["errors"] += 1
            logger.warning(f"Cache GET failed for {key}: {e}")
    if shared_miss and _is_shared_backed(key):
        _clear_shared_backed(key)
        mem_cache_delete(key)
        return None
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
    # Always keep a local copy: this is the offline/fallback tier and the
    # local L1 behind a healthy Valkey, so a subsequent cache_get serves
    # from memory even if Valkey goes down right after the write. This used
    # to run only when the shared write had NOT stored, leaving any earlier
    # L1 copy in place: a later broker outage then resurrected the superseded
    # value from L1 instead of the one just written. A shared-backed write
    # also records provenance (see ``_shared_backed_keys``); a local-only
    # fallback write clears any earlier mark.
    mem_cache_set(key, value, cache_ttl)
    if stored:
        _mark_shared_backed(key)
    else:
        _clear_shared_backed(key)
    return True


# A cold bulk hydration (``get_user_profiles_bulk``) used to write each
# resolved profile back with its own ``cache_set`` -- one SET-with-EXPIRE
# round trip per user on the shared store. Package the whole fan-out into
# ONE server-side Lua EVAL: Valkey scripts are atomic (the MULTI equivalent),
# so every key lands with its TTL or none do, and the write costs a single
# round trip regardless of the number of keys. Large fan-outs are split into
# bounded chunks; any chunk failure fails the WHOLE batch closed, so a
# partial write is never reported as complete.
_SET_MANY_BATCH = 500
_SET_MANY_LUA = r"""
local n = #KEYS
for i = 1, n do
    redis.call('SET', KEYS[i], ARGV[2 * i - 1], 'EX', tonumber(ARGV[2 * i]))
end
return n
"""


def cache_set_many(items, ttl: Optional[int] = None) -> bool:
    """Set N keys with a TTL in ONE shared-store round trip (fail closed).

    ``items`` is a mapping ``{key: value}`` or an iterable of ``(key, value)``
    pairs. Every key receives ``ttl`` (or the configured default). Serialize
    and validate the WHOLE batch before issuing any write, then send it as a
    single Lua EVAL (atomic on the server, equivalent to MULTI). Returns
    ``True`` only when every chunk was accepted; on any broker/serialization
    failure it returns ``False`` and never treats a partial batch as complete.
    L1 mirroring stays with the caller (unlike :func:`cache_set`, which
    mirrors itself), but each accepted chunk records shared-backed
    provenance (see ``_shared_backed_keys``) so a caller-mirrored L1 copy is
    evicted by a definitive shared miss after a sibling invalidation --
    exactly the rule ``cache_set`` applies to its own writes. A failed chunk
    records nothing new: its keys never landed shared (the Lua script is
    atomic per chunk), so caller fallback mirrors keep the legacy
    fall-through -- and any provenance mark left over from an earlier
    shared-backed era for a key that did not land in this attempt is
    cleared, exactly as ``cache_set`` clears it when its shared write does
    not store. Without the clear, the caller's fresh local-only mirror
    would be evicted by the next definitive shared miss on the strength of
    a mark describing a superseded copy. Provenance follows each key's
    LAST occurrence in the batch: a repeated key whose final write never
    landed is local-only even if an earlier occurrence landed, because the
    caller's fallback mirror installs that final value.
    """
    if isinstance(items, dict):
        pairs = list(items.items())
    else:
        pairs = [(key, value) for key, value in items]
    if not pairs:
        return True

    cache_ttl = max(1, int(ttl if ttl is not None else default_cache_ttl()))

    client = get_client()
    if not (client and is_available()):
        # Nothing landed shared (the ``cache_set`` stored=False rule):
        # drop any earlier mark so the caller's local-only fallback keeps
        # the legacy fall-through.
        for key, _value in pairs:
            _clear_shared_backed(key)
        return False

    landed_positions: set = set()
    try:
        wire_pairs = []
        for key, value in pairs:
            serializable = ensure_serializable(value)
            wire_pairs.append(
                (
                    key,
                    json.dumps(
                        serializable, separators=(",", ":"), cls=EnhancedJSONEncoder
                    ),
                )
            )
        for start in range(0, len(wire_pairs), _SET_MANY_BATCH):
            chunk = wire_pairs[start : start + _SET_MANY_BATCH]
            keys = [key for key, _ in chunk]
            args = []
            for key, wire in chunk:
                args.extend((wire, cache_ttl))
            client.eval_lua(_SET_MANY_LUA, keys=keys, args=args)
            # The chunk landed atomically on the shared tier: record its
            # positions BEFORE marking, so a marking failure cannot lose
            # track of keys that did land. Positions rather than key names:
            # a key repeated across a chunk boundary is shared-backed only
            # through its LAST occurrence (the value a caller fallback
            # mirror installs), so an earlier landed occurrence must not
            # spare a later, unlanded rewrite of the same key.
            landed_positions.update(range(start, start + len(chunk)))
            # Record provenance per chunk, so a multi-chunk batch that
            # fails midway still marks exactly the keys that became
            # shared-backed.
            for key in keys:
                _mark_shared_backed(key)
        return True
    except Exception as e:
        # Keys whose last occurrence never landed in this attempt keep no
        # mark (see the docstring): clear any stale earlier mark for them,
        # while keys whose final write landed above stay shared-backed.
        last_position: dict = {}
        for position, (key, _value) in enumerate(pairs):
            last_position[key] = position
        for key, position in last_position.items():
            if position not in landed_positions:
                _clear_shared_backed(key)
        get_cache_stats()["errors"] += 1
        logger.warning(f"Cache SET MANY failed for {len(pairs)} keys: {e}")
        return False


def cache_delete(key: str) -> bool:
    """Delete a value from the shared cache, then drop local state.

    The authoritative shared delete runs BEFORE local L1 entries are dropped.
    A cached read rehydrates a local miss from Valkey, so dropping L1 first --
    or unconditionally, even when the broker delete failed -- left the shared
    copy live with no local owner: the very next read resurrected a value the
    caller had already asked to invalidate. The generation is bumped up front
    so a refresh captured before the delete cannot write stale data back while
    it runs; local eviction happens only once the shared delete succeeds (fail
    closed). With no shared tier to reconcile it stays unconditional.
    """
    client = get_client()
    if not client or not is_available():
        # No shared tier to reconcile: local eviction stays unconditional.
        clear_flight_for_key(key)
        _clear_shared_backed(key)
        return bool(mem_cache_delete(key))

    # Bump the generation and drop coalescing/SWR state before the delete so a
    # refresh captured earlier cannot write stale data back while it runs.
    clear_flight_for_key(key)

    try:
        client.delete(key)
        logger.debug(f"Cache DELETE: {key}")
    except ValkeyOperationError as e:
        stats = get_cache_stats()
        stats["errors"] += 1
        logger.warning(f"Cache DELETE failed for {key}: {e}")
        # The shared copy is still live: keep local L1 so the delete can be
        # retried and no subsequent read rehydrates an invalidated value.
        return False

    _clear_shared_backed(key)
    mem_cache_delete(key)
    return True


def invalidate_cached(key: str) -> bool:
    """Invalidate a cached value (alias for cache_delete)."""
    return cache_delete(key)


def cache_get_many(keys):
    """Bulk-fetch many cache keys in bounded round-trips when possible.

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
    # A caller may pass a generator; normalise once so the MGET batches
    # and the fallback loop both see the complete key list.
    keys = list(keys)
    out = {}
    client = get_client()
    if client and is_available() and hasattr(client, "mget_json"):
        try:
            for start in range(0, len(keys), _MGET_BATCH):
                chunk = keys[start : start + _MGET_BATCH]
                # mget_json is duck-typed on the underlying client.
                bulk = client.mget_json(chunk) or {}
                for k in chunk:
                    v = bulk.get(k)
                    if v is None:
                        # Definitive shared miss (same rule as cache_get): a
                        # shared-backed key was invalidated/expired by a
                        # sibling worker, so drop the stale L1 copy instead
                        # of leaving it for a later single-key read to serve.
                        if _is_shared_backed(k):
                            _clear_shared_backed(k)
                            mem_cache_delete(k)
                        continue
                    bounded = validate_cached_value(v)
                    if bounded is None:
                        stats = get_cache_stats()
                        stats["errors"] += 1
                        logger.warning(
                            f"Rejected oversized/malformed shared cache value for {k}"
                        )
                        continue
                    _mark_shared_backed(k)
                    out[k] = reconstruct_object(bounded)
            return out
        except ValkeyOperationError as exc:
            logger.warning(f"Cache GET_MANY failed (falling back): {exc}")
            # A failed batch must not leave a partial result looking
            # complete: rebuild every key on the fallback path.
            out = {}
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
    """Perform KEYS-based invalidation without pattern validation.

    The authoritative shared delete runs BEFORE local L1 entries are dropped.
    A cached read rehydrates a local miss from Valkey, so clearing L1 first
    left a failed broker delete with a still-live shared copy: the very next
    read (here or on a sibling worker) resurrected a value the caller had
    already asked to invalidate. The generation is bumped up front so a
    refresh captured before the delete cannot write stale data back while it
    runs; the local eviction happens only once the shared delete succeeds.
    Eviction is per landed delete chunk: when a later chunk fails, the keys
    of chunks that already landed are deleted from the shared tier for good,
    so their local provenance/L1 copies are dropped then and there -- a
    local-only L1 copy would otherwise keep serving the invalidated value
    through the legacy fall-through (it has no shared-backed mark to trigger
    the definitive-miss eviction). Keys in the failed/later chunks keep
    their local state so the whole invalidation can be retried.
    """
    client = get_client()
    if not client or not is_available():
        # No shared tier to reconcile: local eviction stays unconditional.
        _clear_shared_backed_pattern(pattern)
        return clear_local_and_bump(pattern)

    bump_generation_and_clear_flights(pattern)

    landed_keys: list = []
    try:
        if _is_exact_key_pattern(pattern):
            # At most one key can match: DEL it directly instead of scanning
            # the whole shared keyspace to find it (see _is_exact_key_pattern).
            keys = [pattern]
        else:
            keys = client.keys(pattern)
        count = 0
        if keys:
            for start in range(0, len(keys), _INVALIDATE_DELETE_BATCH):
                chunk = keys[start : start + _INVALIDATE_DELETE_BATCH]
                count += int(client.delete(*chunk))
                # The chunk's shared copies are gone for good: record its
                # keys before the next chunk, so a later failure can drop
                # exactly the landed keys' local state (see docstring).
                landed_keys.extend(chunk)
    except ValkeyOperationError as e:
        # Drop local state only for chunks that landed: their shared copies
        # no longer exist, so keeping L1 would serve invalidated values --
        # for local-only copies, indefinitely (no mark to evict them on the
        # next definitive miss). The failed/later chunks keep local L1 so
        # both tiers agree there and a retry can finish the invalidation.
        for key in landed_keys:
            _clear_shared_backed(key)
            mem_cache_delete(key)
        stats = get_cache_stats()
        stats["errors"] += 1
        logger.warning(f"Cache INVALIDATE pattern failed for {pattern}: {e}")
        return 0

    _clear_shared_backed_pattern(pattern)
    mem_count = clear_local_pattern(pattern)
    logger.debug(
        f"Cache INVALIDATE pattern '{pattern}': {count} keys from Valkey, {mem_count} from Memory"
    )
    return count + mem_count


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


def invalidate_key_and_variants(key: str) -> int:
    """Invalidate ``key`` and every variant cached beneath it.

    One logical value can be filed under several key shapes: the default
    call of ``user_servers:int:<uid>`` and an explicit page of
    ``user_servers:int:<uid>:limit:int:<n>``. Invalidating only a remembered
    shape left the others serving stale data until TTL. Treat the base key
    as a tag: delete it exactly, then clear its ``:*`` namespace so a
    variant introduced later is covered without editing every invalidator.

    Widening is skipped for keys carrying glob syntax (the pattern would
    over-match) and for keys with no namespace separator (a bare prefix such
    as ``user_servers`` would wipe every caller's entry).
    """
    total = int(bool(cache_delete(key)))
    if _is_exact_key_pattern(key) and ":" in key:
        total += invalidate_pattern(f"{key}:*")
    return total
