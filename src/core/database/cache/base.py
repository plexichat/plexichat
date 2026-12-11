"""
Base types and in-memory cache fallback for the cache module.

Provides CacheError exception and in-memory cache dictionary
used as fallback when Valkey is unavailable.
"""

import functools
import itertools
import sys
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

import utils.config as config

# Cache storage. Entries stay ``(expiry, value)`` 2-tuples: several callers and
# tests read that shape directly. Approximate per-key sizes live in a parallel
# dict so the tier can be bounded by bytes as well as by entry count.
_mem_cache: Dict[str, Tuple[float, Any]] = {}
_mem_cache_sizes: Dict[str, int] = {}
_mem_cache_total_bytes = 0
_MEM_CACHE_MAX_SIZE = 1000

# Soft byte ceiling for the process-local tier. A *single* value bigger than
# this is never cached (rather than evicting the whole tier for one entry), so
# one oversized response cannot blow the in-process memory bound.
_MEM_CACHE_MAX_BYTES = 8 * 1024 * 1024

# Guards every read-modify-write on _mem_cache. The cached decorator and
# cache invalidation run on unrelated threads (request handlers, SFU/event
# callbacks, background reapers); without this lock two threads racing in
# mem_cache_clear_pattern / the eviction loop snapshot the same key list
# and the second ``del`` raises KeyError (seen as
# ``KeyError: 'has_perm:...'`` under parallel test load).
_mem_cache_lock = threading.Lock()

# Default TTLs used by the in-memory fallback tier. Mirror valkey's
# ``ttl.*`` so both tiers behave identically.
_DEFAULT_TTLS = {"cache": 60, "presence": 300, "session": 1800}
_DEFAULT_CACHE_TTL = _DEFAULT_TTLS["cache"]


def default_ttl(kind: str = "cache") -> int:
    """Effective default TTL for ``kind`` (cache/presence/session), honoring
    the configured ``valkey.ttl.<kind>`` even when Valkey is not connected.
    Keeps the in-memory fallback and the Valkey tier on the same expiry."""
    try:
        valkey_cfg = config.get("valkey") or config.get("redis") or {}
        ttl = (valkey_cfg.get("ttl", {}) or {}).get(kind, _DEFAULT_TTLS.get(kind, 60))
        return int(ttl)
    except (TypeError, ValueError):
        return _DEFAULT_TTLS.get(kind, 60)


def default_cache_ttl() -> int:
    """Effective default cache TTL (see ``default_ttl``)."""
    return default_ttl("cache")


class CacheError(Exception):
    """Base exception for cache operations."""

    pass


# A wide container is sampled, never walked in full, on the cache write path.
# The old loop iterated every element of a dict/list before the byte cap could
# reject the value: a single 1M-element payload cost ~400 ms to size on every
# write (and again on every ``_reconcile_sizes_locked`` rebuild), so one
# oversized response could pin a worker and serialize writers behind the tier
# lock. Sampling the head *and* tail keeps the cost O(1) in the container size
# while still observing a single oversized element parked at either end.
_SIZE_SAMPLE_ITEMS = 256


def _sample_items(items: Iterable[Any], count: int) -> Iterable[Any]:
    """Yield at most ``_SIZE_SAMPLE_ITEMS`` distinct items from ``items``.

    ``count`` is the container length, so the head/tail windows never overlap
    for small containers (their estimate stays exactly the old, full sum) and
    cover at most one sample-budget of elements for large ones. The tail is
    walked via ``reversed`` where available, which is O(1) to start for dicts
    and sequences; unordered/non-reversible containers (sets) contribute only
    their head.
    """
    head = min(count, _SIZE_SAMPLE_ITEMS // 2)
    tail = min(count - head, _SIZE_SAMPLE_ITEMS - head)
    yield from itertools.islice(iter(items), head)
    if tail:
        try:
            reverse_iter = reversed(items)  # type: ignore[call-overload]
        except TypeError:
            return
        yield from itertools.islice(reverse_iter, tail)


def _approx_cache_size(value: Any) -> int:
    """Cheap, shallow, *bounded-work* estimate of a value's footprint in bytes.

    This is a bound, not an exact measurement: one container level is sampled
    so a large list/dict of strings is sized meaningfully, while deeply nested
    or unknown objects fall back to their own ``getsizeof``. Both the nesting
    depth and the number of visited elements are bounded, so the hot write
    path cannot itself be DoS'd by a hostile payload. Unseen elements are
    extrapolated using the largest sampled element, so the estimate stays on
    the safe (over-estimating) side of the byte cap.
    """
    try:
        if isinstance(value, (str, bytes, bytearray)):
            return len(value) + 64
        if isinstance(value, dict):
            total = sys.getsizeof(value) + 64
            count = len(value)
            sampled = 0
            sampled_bytes = 0
            max_pair = 0
            for key, item in _sample_items(value.items(), count):
                pair = (
                    (len(key) if isinstance(key, str) else 32)
                    + 96
                    + sys.getsizeof(item)
                )
                sampled += 1
                sampled_bytes += pair
                max_pair = max(max_pair, pair)
            # Unsampled elements are charged at the largest sampled rate, so a
            # short sample can never make a wide container look smaller than
            # its measured elements suggest.
            return total + sampled_bytes + max_pair * (count - sampled)
        if isinstance(value, (list, tuple, set, frozenset)):
            total = sys.getsizeof(value) + 64
            count = len(value)
            sampled = 0
            sampled_bytes = 0
            max_item = 0
            for item in _sample_items(value, count):
                item_size = sys.getsizeof(item) + 32
                sampled += 1
                sampled_bytes += item_size
                max_item = max(max_item, item_size)
            return total + sampled_bytes + max_item * (count - sampled)
        return sys.getsizeof(value) + 64
    except Exception:
        # Fail closed with a conservative estimate rather than letting a
        # hostile __sizeof__/iteration skip the byte cap.
        return 1024


def _cache_key_size(key: Any) -> int:
    """Approximate bytes retained for a cache key, counted toward the byte cap.

    Keys live in ``_mem_cache`` for exactly as long as their values, so a
    value-only byte counter is not a memory bound: a handful of entries with
    very large (often request-derived) keys could pin far more memory than
    ``_MEM_CACHE_MAX_BYTES`` advertises while the entry cap stayed silent.
    Strings are measured in UTF-8 bytes; other key types fall back to repr.
    """
    if isinstance(key, str):
        return len(key.encode("utf-8", "ignore")) + 64
    if isinstance(key, (bytes, bytearray)):
        return len(key) + 64
    return len(repr(key)) + 64


# A full key-set comparison used to run on *every* cache write to detect direct
# external mutation of ``_mem_cache``. Comparing two ~1000-key ``dict_keys``
# views is O(n) and allocates a temporary set (~30us at the entry cap), and it
# runs while holding ``_mem_cache_lock`` -- so a burst of writes serialised
# behind that scan. In-module mutations keep the two dicts in sync by
# construction; the external mutations callers/tests actually make are clears
# and inserts, both of which change the length and are caught in O(1). A bounded
# periodic full rebuild keeps the safety net for same-length key swaps (and for
# direct value overwrites, which the old key-set check never caught) without
# taxing the common write path.
_MEM_CACHE_RECONCILE_INTERVAL = 128
_mem_cache_writes_since_reconcile = 0
_mem_cache_full_reconciles = 0


def _reconcile_sizes_locked() -> None:
    """Rebuild size bookkeeping if code outside this module mutated the dict.

    Fast path is O(1): a length mismatch means ``_mem_cache`` was cleared or a
    key was added/removed outside this module, so rebuild immediately. When the
    lengths match, rebuild at most once every ``_MEM_CACHE_RECONCILE_INTERVAL``
    writes instead of comparing the whole key set on every write. The periodic
    rebuild still bounds staleness after a same-length key swap or value
    overwrite. Caller holds ``_mem_cache_lock``.
    """
    global _mem_cache_total_bytes, _mem_cache_writes_since_reconcile
    global _mem_cache_full_reconciles
    _mem_cache_writes_since_reconcile += 1
    if (
        len(_mem_cache_sizes) == len(_mem_cache)
        and _mem_cache_writes_since_reconcile < _MEM_CACHE_RECONCILE_INTERVAL
    ):
        return
    _mem_cache_writes_since_reconcile = 0
    _mem_cache_full_reconciles += 1
    _mem_cache_sizes.clear()
    _mem_cache_total_bytes = 0
    for key, (_, value) in _mem_cache.items():
        size = _approx_cache_size(value) + _cache_key_size(key)
        _mem_cache_sizes[key] = size
        _mem_cache_total_bytes += size


def _evict_to_fit_locked(extra_bytes: int) -> None:
    """Evict oldest (insertion-order) entries until both caps allow ``extra_bytes``.

    Re-inserting a key moves it to the end, so this behaves as a coarse LRU:
    a hot key that is refreshed often is protected from eviction.
    """
    global _mem_cache_total_bytes
    while _mem_cache and (
        len(_mem_cache) >= _MEM_CACHE_MAX_SIZE
        or _mem_cache_total_bytes + extra_bytes > _MEM_CACHE_MAX_BYTES
    ):
        oldest = next(iter(_mem_cache))
        _mem_cache.pop(oldest, None)
        _mem_cache_total_bytes -= _mem_cache_sizes.pop(oldest, 0)
    if _mem_cache_total_bytes < 0:  # defensive: external dict mutation
        _mem_cache_total_bytes = 0


def mem_cache_get(key: str) -> Optional[Any]:
    """Get a value from the in-memory cache, handling expiry.

    The hot hit path is lock-free: dict lookups are atomic under the CPython
    GIL, so a warm L1 read (the whole point of the opt-in decorator tier) does
    not serialise behind writers/evictions. Only an expired entry takes the
    lock, so it can be removed and its byte accounting updated safely.
    """
    global _mem_cache_total_bytes

    entry = _mem_cache.get(key)
    if entry is None:
        return None
    expiry, value = entry
    if expiry > time.time():
        return value

    with _mem_cache_lock:
        # Re-check under the lock: another thread may have refreshed or
        # removed the entry while we waited, so never double-decrement.
        entry = _mem_cache.get(key)
        if entry is not None and entry[0] <= time.time():
            _mem_cache.pop(key, None)
            _mem_cache_total_bytes -= _mem_cache_sizes.pop(key, 0)
            if _mem_cache_total_bytes < 0:
                _mem_cache_total_bytes = 0
    return None


def mem_cache_set(key: str, value: Any, ttl: int) -> None:
    """Set a value in the in-memory cache with TTL, within the entry/byte caps."""
    global _mem_cache_total_bytes

    size = _approx_cache_size(value) + _cache_key_size(key)
    with _mem_cache_lock:
        _reconcile_sizes_locked()

        # A single oversized key+value must not evict the entire tier or
        # exceed the byte ceiling on its own. Drop any prior copy of the key
        # first. An oversized entry is simply not cached (callers recompute
        # from the authoritative source), so the byte cap stays hard.
        old = _mem_cache.pop(key, None)
        if old is not None:
            _mem_cache_total_bytes -= _mem_cache_sizes.pop(key, 0)
        if size > _MEM_CACHE_MAX_BYTES:
            if _mem_cache_total_bytes < 0:
                _mem_cache_total_bytes = 0
            return

        _evict_to_fit_locked(size)
        _mem_cache[key] = (time.time() + ttl, value)
        _mem_cache_sizes[key] = size
        _mem_cache_total_bytes += size


def mem_cache_delete(key: str) -> bool:
    """Delete a key from the in-memory cache."""
    global _mem_cache_total_bytes
    # ``cache_delete`` routes through here on every path. Drop any coalesced
    # copy in the current request scope so a same-request read cannot serve a
    # value that was just invalidated. Lazy import avoids a module cycle.
    try:
        from .request_local import invalidate_request_key

        invalidate_request_key(key)
    except Exception:  # coalescing is an optimisation, never a delete failure
        pass
    with _mem_cache_lock:
        if key in _mem_cache:
            _mem_cache.pop(key, None)
            _mem_cache_total_bytes -= _mem_cache_sizes.pop(key, 0)
            if _mem_cache_total_bytes < 0:
                _mem_cache_total_bytes = 0
            return True
        return False


# Glob metacharacters understood by fnmatch. Everything before the first one
# is a literal prefix that every matching key must start with.
_GLOB_METACHARS = frozenset("*?[")


def _literal_glob_prefix(pattern: str) -> Tuple[str, bool]:
    """Return ``(literal_prefix, has_metachars)`` for a glob ``pattern``."""
    for index, char in enumerate(pattern):
        if char in _GLOB_METACHARS:
            return pattern[:index], True
    return pattern, False


@functools.lru_cache(maxsize=512)
def _glob_matcher(normalized_pattern: str):
    """Compiled ``fnmatch.translate`` matcher for one (normalized) pattern.

    Invalidation namespaces repeat on every write (the same few patterns per
    message send), so caching the translation+compile removes that fixed
    cost from every call after the first.
    """
    import fnmatch
    import re

    return re.compile(fnmatch.translate(normalized_pattern)).match


def _simple_star_matches(keys: Iterable[Any], pattern: str) -> List[Any]:
    """Regex-free match for a star-only glob (no ``?``/``[``) over str keys.

    ``*`` is the only metacharacter, so matching reduces to C-level
    ``startswith``/``endswith``/``in``/``find`` over the literal segments
    between stars -- no regex compile or per-candidate match at all. This is
    the overwhelmingly common invalidation shape (``prefix:*``, ``*``,
    ``*:suffix``). One segment on a leading star is a suffix test, on a
    trailing star a prefix test, on both a substring test; more segments are
    matched in order, never overlapping. Assumes ``keys`` are strings (the
    caller falls back to the ``str()``-converting scan on ``AttributeError``/
    ``TypeError``); matched set equals ``fnmatch`` for star-only patterns.
    """
    segments = [seg for seg in pattern.split("*") if seg]
    if not segments:
        return list(keys)
    if len(segments) == 1:
        seg = segments[0]
        if pattern.startswith("*"):
            if pattern.endswith("*"):
                return [k for k in keys if seg in k]
            return [k for k in keys if k.endswith(seg)]
        return [k for k in keys if k.startswith(seg)]

    starts_star = pattern.startswith("*")
    ends_star = pattern.endswith("*")
    lo = 0 if starts_star else 1
    hi = len(segments) if ends_star else len(segments) - 1
    middle = segments[lo:hi]
    min_len = sum(len(seg) for seg in segments)
    out: List[Any] = []
    for key in keys:
        if len(key) < min_len:
            continue
        pos = 0
        end = len(key)
        if not starts_star:
            if not key.startswith(segments[0]):
                continue
            pos = len(segments[0])
        if not ends_star:
            if not key.endswith(segments[-1]):
                continue
            end -= len(segments[-1])
        for seg in middle:
            idx = key.find(seg, pos, end)
            if idx < 0:
                break
            pos = idx + len(seg)
        else:
            out.append(key)
    return out


def _matching_keys(keys: Iterable[Any], pattern: str) -> List[Any]:
    """Keys from ``keys`` matching glob ``pattern``, in ONE pass.

    The old code scanned the whole tier up to twice per invalidation: a
    ``normcase``+``startswith`` precheck pass, then ``fnmatch.fnmatch`` (per-key
    normcase, translate-cache lookup and regex match) over *every* key. Here
    keys failing the literal-prefix test are dropped in the single pass and
    never reach the regex, the glob is only compiled once a candidate
    actually exists (the common no-match invalidation pays no compile at
    all), and on POSIX (identity ``normcase``) the per-key normcase call
    disappears too. The matched set is identical to ``fnmatch.fnmatch`` on
    every platform: on a case-folding ``normcase`` both pattern and keys are
    still normalized before matching. Star-only patterns on the identity
    path skip the regex entirely (see :func:`_simple_star_matches`); the
    ``keys`` argument is normally a dict, whose exact-pattern case stays O(1).
    """
    import os

    pattern_str = str(pattern)
    literal, has_metachars = _literal_glob_prefix(pattern_str)
    # POSIX normcase is the identity; the ntpath one lowercases and maps
    # ``/`` to ``\\``. Probe once instead of assuming the platform.
    identity_normcase = os.path.normcase("AaZz09") == "AaZz09"
    normcase = os.path.normcase

    if not has_metachars:
        # No metacharacters: fnmatch matches only the exact string.
        if identity_normcase and isinstance(keys, (dict, set, frozenset)):
            return [literal] if literal in keys else []
        wanted = literal if identity_normcase else normcase(literal)
        out: List[Any] = []
        for key in keys:
            text = key if isinstance(key, str) else str(key)
            if not identity_normcase:
                text = normcase(text)
            if text == wanted:
                out.append(key)
        return out

    if (
        identity_normcase
        and "*" in pattern_str
        and "?" not in pattern_str
        and "[" not in pattern_str
    ):
        try:
            return _simple_star_matches(keys, pattern_str)
        except (AttributeError, TypeError):
            pass  # non-str key: fall through to the str()-converting scan

    if identity_normcase:
        prefix = literal
        normalized_pattern = pattern_str
    else:
        prefix = normcase(literal)
        normalized_pattern = normcase(pattern_str)

    # Literal suffix after the last ``*``/``?`` (truncated past any ``[...]``
    # group, whose contents are alternation, not literal text): every match
    # must end with it. This is what makes leading-wildcard patterns such as
    # ``*:TokenInfo:<uid>`` cheap -- the suffix rejects nearly every key in C
    # instead of regex-matching all of them.
    suffix_source = normalized_pattern
    last_star = max(suffix_source.rfind("*"), suffix_source.rfind("?"))
    tail = suffix_source[last_star + 1 :] if last_star >= 0 else ""
    if "[" in tail:
        tail = tail.rsplit("]", 1)[-1] if "]" in tail else ""
    suffix = tail

    candidates: List[Tuple[Any, str]] = []
    for key in keys:
        text = key if isinstance(key, str) else str(key)
        if not identity_normcase:
            text = normcase(text)
        # A glob can only match a key carrying its literal prefix; patterns
        # starting with a wildcard have an empty prefix and match-test all.
        if prefix and not text.startswith(prefix):
            continue
        if suffix and not text.endswith(suffix):
            continue
        candidates.append((key, text))
    if not candidates:
        return []
    matcher = _glob_matcher(normalized_pattern)
    return [key for key, text in candidates if matcher(text)]


def _matching_mem_keys_locked(pattern: str) -> List[Any]:
    """Keys of ``_mem_cache`` matching ``pattern``. Caller holds the lock."""
    return _matching_keys(_mem_cache, pattern)


def mem_cache_clear_pattern(pattern: str) -> int:
    """Clear in-memory cache entries matching a pattern.

    The message-send hot path invalidates several empty namespaces per write
    while the cache fills with long-lived ``msg:obj:{id}`` entries, so this
    must stay a single prefix-filtered pass (see
    :func:`_matching_mem_keys_locked`) rather than a full ``fnmatch`` scan
    per key. The matched set is unchanged.
    """
    global _mem_cache_total_bytes

    with _mem_cache_lock:
        keys = _matching_mem_keys_locked(pattern)
        for k in keys:
            _mem_cache.pop(k, None)
            _mem_cache_total_bytes -= _mem_cache_sizes.pop(k, 0)
        if _mem_cache_total_bytes < 0:
            _mem_cache_total_bytes = 0
        return len(keys)


def mem_cache_matching_keys(pattern: str) -> List[str]:
    """Return in-memory cache keys matching a glob ``pattern``."""
    with _mem_cache_lock:
        return _matching_mem_keys_locked(pattern)
