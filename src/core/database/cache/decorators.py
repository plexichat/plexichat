"""
Decorator-based caching with Valkey and in-memory fallback.

Provides the @cached decorator that supports both sync and async functions.
The opt-in ``single_flight`` and ``stale_while_revalidate`` modes coalesce
concurrent cold misses and serve a bounded-stale local copy while one refresh
runs in the background. Both are off by default, so every other cached route
keeps the legacy Valkey-first behaviour.
"""

import asyncio
import inspect
import json
import math
import threading
import time
from typing import (
    Any,
    Awaitable,
    Callable,
    Dict,
    Optional,
    Tuple,
    cast,
)
from functools import wraps

import utils.logger as logger
from ..valkey_client import (
    get_client,
    is_available,
    ValkeyOperationError,
    JsonSerializable,
)
from .base import (
    _matching_keys,
    mem_cache_clear_pattern,
    mem_cache_get,
    mem_cache_set,
    default_cache_ttl,
)
from .serialization import generate_cache_key, ensure_serializable, reconstruct_object

try:
    from .bounded import validate_cached_value as _shared_validate_cached_value
except ImportError:  # deployment without the shared helper: use local validator
    _shared_validate_cached_value = None

_cache_stats: dict = {"hits": 0, "misses": 0, "errors": 0}

# Hard absolute ceiling (seconds) for an opt-in process-local L1 entry. Even
# when a caller passes a large ``ttl``/``l1_ttl``, the staged copy dies within
# this window, bounding how stale another worker's invalidation can leave us.
# Only opt-in routes are affected; the default Valkey-first path is unchanged.
_L1_MAX_TTL_SECONDS = 30

# Hard ceiling (seconds) on how long a SWR hit may be served past the fresh L1
# deadline. This is the "bounded" part of stale-while-revalidate: even if a
# caller requests an enormous stale window, a value is never served older than
# ``_L1_MAX_TTL_SECONDS + _SWR_MAX_STALE_SECONDS`` after it was computed.
_SWR_MAX_STALE_SECONDS = 15
_SWR_DEFAULT_STALE_SECONDS = 5

# --- Bounded cross-worker coalescing -----------------------------------------
# ``single_flight``/SWR above are process-local: N replicas can still miss the
# same shared key at the same instant and each recompute it. The opt-in
# ``cross_worker_flight`` mode takes a short-lived, token-guarded claim on the
# shared backend before recomputing. Only the claim holder computes; every
# other worker waits on the claim (for a bounded window) and then re-reads the
# value it published. Both windows are hard-capped so a crashed holder is
# reclaimable after the claim TTL and no waiter can block indefinitely.
_CROSS_WORKER_CLAIM_TTL_SECONDS = 5
_CROSS_WORKER_WAIT_TIMEOUT_SECONDS = 6
_CROSS_WORKER_MAX_CLAIM_TTL_SECONDS = 30
_CROSS_WORKER_MAX_WAIT_TIMEOUT_SECONDS = 60
# Distinct from ``None``: a legitimately cached ``None`` must still be reusable.
_CROSS_WORKER_MISS = object()


def _cross_worker_windows() -> Tuple[int, float]:
    """Bounded (claim TTL seconds, wait timeout seconds) for a flight claim.

    The wait is at least as long as the claim TTL, so a waiter can always
    outlast a holder that crashed before releasing, but never exceeds the
    hard ceiling however the constants are tuned.
    """
    claim = min(
        max(1, _CROSS_WORKER_CLAIM_TTL_SECONDS),
        _CROSS_WORKER_MAX_CLAIM_TTL_SECONDS,
    )
    wait = min(
        max(claim, _CROSS_WORKER_WAIT_TIMEOUT_SECONDS),
        _CROSS_WORKER_MAX_WAIT_TIMEOUT_SECONDS,
    )
    return claim, float(wait)


def _cross_worker_claim_key(cache_key: str) -> str:
    """Claim namespace for a shared cache key (kept apart from value keys)."""
    return f"cacheflight:{cache_key}"


# --- Bounded decode of the cross-worker cache read ------------------------
# The Valkey tier behind ``@cached`` is written by whichever worker computed
# the value.  A sibling worker -- or any peer with cache-write access -- can
# therefore place an arbitrary JSON document under any cache key.  The old
# reader fed that raw text straight through ``get_json``'s ``json.loads`` and
# then into ``reconstruct_object`` (recursive, allocation-heavy), and installed
# it into this worker's process-local L1 *before* either step.  A deeply nested
# or oversized document could exhaust this worker's stack/memory and poison
# the L1 for every later read.  Decode under hard byte/shape bounds instead:
# any violation is a cache MISS, so the caller recomputes from the
# authoritative source (fail closed).
MAX_CACHED_VALUE_BYTES = 1024 * 1024
MAX_CACHED_VALUE_DEPTH = 32
MAX_CACHED_VALUE_NODES = 16384
MAX_CACHED_VALUE_STRING_CHARS = 512 * 1024
MAX_CACHED_VALUE_KEY_CHARS = 512
MAX_CACHED_VALUE_KEYS = 2048
MAX_CACHED_VALUE_SEQUENCE = 8192


def validate_cached_value(value: Any) -> Optional[Any]:
    """Validate an ALREADY-DECODED shared-cache value under the shape ceilings.

    Callers that obtained the canonical object from a boundary JSON reader
    (``get_json``/``mget_json`` in the Valkey mixin) must use this helper, not
    :func:`decode_cached_value`: a ``str`` here is a cached string value, not
    JSON text to be parsed a second time. Re-parsing it rejected valid cached
    strings fleet-wide, and coerced numeric-looking strings into numbers.

    Every violation fails closed as ``None`` -- a cache miss -- never a widened
    authorization map. ``value`` is never mutated. The walk is iterative so
    attacker-controlled nesting can never exhaust the Python stack.
    """
    stack = [(value, 1)]
    nodes = 0
    total_bytes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > MAX_CACHED_VALUE_NODES or depth > MAX_CACHED_VALUE_DEPTH:
            return None
        if node is None or isinstance(node, bool):
            total_bytes += 5
        elif isinstance(node, int):
            total_bytes += 20
        elif isinstance(node, float):
            if not math.isfinite(node):
                return None
            total_bytes += 24
        elif isinstance(node, str):
            if len(node) > MAX_CACHED_VALUE_STRING_CHARS:
                return None
            encoded_len = len(node.encode("utf-8"))
            if encoded_len > MAX_CACHED_VALUE_STRING_CHARS:
                return None
            total_bytes += encoded_len
        elif isinstance(node, (list, tuple)):
            if len(node) > MAX_CACHED_VALUE_SEQUENCE:
                return None
            total_bytes += 1
            for item in node:
                stack.append((item, depth + 1))
        elif isinstance(node, dict):
            if len(node) > MAX_CACHED_VALUE_KEYS:
                return None
            total_bytes += 1
            for key, item in node.items():
                if (
                    not isinstance(key, str)
                    or not key
                    or len(key) > MAX_CACHED_VALUE_KEY_CHARS
                ):
                    return None
                total_bytes += len(key.encode("utf-8"))
                stack.append((item, depth + 1))
        else:
            # Unexpected Python object from the shared cache: refuse rather
            # than let reconstruct_object reflect into it.
            return None
        if total_bytes > MAX_CACHED_VALUE_BYTES:
            return None
    return value


def decode_cached_value(raw: Any) -> Optional[Any]:
    """Parse raw JSON text/bytes ONCE, then validate its shape fail-closed.

    Use this only for text/bytes straight from a shared GET, where the byte
    ceiling must be applied before ``json.loads``. For an already-decoded
    value use :func:`validate_cached_value` instead: re-parsing a decoded
    string rejects valid data and coerces numeric-looking strings into numbers.
    """
    if isinstance(raw, (str, bytes, bytearray)):
        try:
            text = (
                bytes(raw).decode("utf-8")
                if isinstance(raw, (bytes, bytearray))
                else raw
            )
        except UnicodeDecodeError:
            return None
        # Pre-parse ceiling: a peer cannot pin unbounded json.loads work.
        if len(text.encode("utf-8")) > MAX_CACHED_VALUE_BYTES:
            return None
        try:
            value = json.loads(text)
        except (ValueError, TypeError, RecursionError):
            return None
    else:
        value = raw
    return validate_cached_value(value)


def _validate_shared_decoded(value: Any) -> Optional[Any]:
    """Shape-check an already-decoded shared value without parsing it again.

    Prefer the shared ``.bounded`` validator so both boundary readers agree on
    the enforced ceilings; fall back to the equivalent local walk when that
    deployment helper is unavailable.
    """
    if _shared_validate_cached_value is not None:
        return _shared_validate_cached_value(value)
    return validate_cached_value(value)


def _shared_read(cache_key: str) -> Tuple[bool, Any]:
    """Read the shared tier under the same bounded, fail-closed rules.

    Returns ``(had_value, bounded_value)``. ``bounded_value`` is ``None`` when
    the key was absent, the value violated the decode bounds, or the backend
    failed -- every case the caller must treat as a miss and recompute. Backend
    failures are counted/logged here so the normal read path and the
    post-claim re-read share identical accounting.
    """
    client = get_client()
    if client is None or not is_available():
        return False, None
    try:
        if hasattr(client, "get"):
            # Raw text/bytes from GET: one parse under the pre-parse byte cap.
            # A None here is a definitive miss: get_json reads through get()
            # on the real client, so calling it afterwards would issue a
            # second identical GET for every miss.
            raw = client.get(cache_key)
            if raw is None:
                return False, None
            return True, decode_cached_value(raw)
        # get_json already decoded (and shape-checked) the canonical object;
        # only re-validate its shape here, never json.loads a decoded string.
        decoded = client.get_json(cache_key)
        if decoded is None:
            return False, None
        return True, _validate_shared_decoded(decoded)
    except ValkeyOperationError as e:
        _cache_stats["errors"] += 1
        logger.warning(f"Cache GET failed for {cache_key}: {e}")
        return False, None


# First-parameter names that mark the decorated callable as a method. The
# bound instance is part of every call's ``args`` but must not participate in
# the default cache key: its ``repr`` carries the object's memory address, so
# including it pins each key to one instance (no cross-instance hits) and
# mints a fresh, never-reused key per instance (key explosion in Valkey).
_METHOD_SELF_NAMES = frozenset({"self", "cls", "mcs"})

# Process-local single-flight / SWR state. Every map is keyed by the *exact*
# cache key, which already embeds the credential via the caller's key_builder,
# so two credentials can never share an in-flight result or a stale copy.
# All mutation happens under ``_flight_lock``; the write path takes it before
# ``base._mem_cache_lock`` (never the reverse), so the lock order is consistent
# with invalidation (``clear_local_and_bump``).
_flight_lock = threading.Lock()
_invalidation_generation = 0
_async_inflight: Dict[str, asyncio.Future] = {}
_sync_inflight: Dict[str, "_SyncFlight"] = {}
_swr_meta: Dict[str, Tuple[float, float]] = {}  # key -> (fresh_until, stale_until)
# ``_swr_meta`` is a secondary structure keyed by the same request-derived key
# as the L1 tier (hard-capped in ``base.mem_cache_set``). Its entries used to
# be removed only by a later read of that exact key or by an invalidation, so
# a write-only flood of distinct keys grew it without bound even after the L1
# entry itself had been evicted. Cap it on the write path and keep insertion
# order as recency (re-setting a key moves it to the end) so eviction drops the
# least-recently-written verdict. Dropping bookkeeping is safe: the L1 value
# still carries its own expiry at the stale ceiling, so no copy can be served
# past that ceiling; a missing meta just means no background revalidation.
_SWR_META_MAX_ENTRIES = 2048
_background_tasks: set = set()


class _SyncFlight:
    """One in-flight sync computation shared by every waiter on a key."""

    __slots__ = ("done", "result", "error")

    def __init__(self) -> None:
        self.done = threading.Event()
        self.result: Any = None
        self.error: Optional[BaseException] = None


def _drops_first_arg(func: Callable[..., Any]) -> bool:
    """Return True when the decorated callable is a method.

    Detected via the conventional first-parameter name (``self``/``cls``).
    Plain functions keep every argument in the key; only methods drop the
    bound instance, which carries no request identity (callers partition by
    arguments such as the authenticated user instead).
    """
    try:
        params = list(inspect.signature(func).parameters.values())
    except (TypeError, ValueError):
        return False
    if not params:
        return False
    first = params[0]
    return first.name in _METHOD_SELF_NAMES and first.kind in (
        inspect.Parameter.POSITIONAL_ONLY,
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
    )


def _track_task(task: asyncio.Future) -> None:
    """Keep a strong reference to a background task until it finishes."""
    _background_tasks.add(task)
    task.add_done_callback(_background_tasks.discard)


def clear_flight_for_key(key: str) -> None:
    """Drop coalescing/stale state for one key and bump the generation.

    Any refresh captured before the bump will see a mismatched generation at
    write time and discard its result, so a mutation can never be undone by a
    background refresh that started before it.
    """
    global _invalidation_generation
    with _flight_lock:
        _invalidation_generation += 1
        _async_inflight.pop(key, None)
        _sync_inflight.pop(key, None)
        _swr_meta.pop(key, None)


def _clear_flights_for_pattern_locked(pattern: str) -> None:
    """Drop in-flight/SWR refresh state for ``pattern``. Caller holds the lock.

    Reuses the mem tier's single-pass matcher (:func:`base._matching_keys`)
    instead of a per-key ``fnmatch.fnmatch`` over every SWR entry (up to
    ``_SWR_META_MAX_ENTRIES`` keys, regex + normcase + translate lookup each)
    on every pattern invalidation; the matched set is unchanged.
    """
    for key in _matching_keys(_swr_meta, pattern):
        _swr_meta.pop(key, None)
        _async_inflight.pop(key, None)
        _sync_inflight.pop(key, None)


def bump_generation_and_clear_flights(pattern: str) -> None:
    """Bump the generation and drop matching in-flight refreshes, not L1.

    Callers issuing an authoritative shared delete call this *before* the
    delete so a refresh captured earlier cannot write stale data back while
    the delete runs. The local L1 eviction is deliberately separate and must
    only happen once the shared delete is known to have succeeded: a cached
    read rehydrates a local miss from the shared copy, so dropping L1 first
    lets a failed broker delete resurrect a value the caller invalidated.
    """
    global _invalidation_generation
    with _flight_lock:
        _invalidation_generation += 1
        _clear_flights_for_pattern_locked(pattern)


def clear_local_pattern(pattern: str) -> int:
    """Drop matching local L1 entries without bumping the generation."""
    with _flight_lock:
        return mem_cache_clear_pattern(pattern)


def clear_local_and_bump(pattern: str) -> int:
    """Drop matching L1/SWR state and bump the generation atomically.

    Kept for the offline path (no shared tier to reconcile) and callers that
    want both operations under one lock. Also used by ``invalidate_pattern``
    so a namespace invalidation (e.g. a reaction mutation) clears local
    stale copies and in-flight refreshes under the write path's lock.
    """
    global _invalidation_generation
    with _flight_lock:
        count = mem_cache_clear_pattern(pattern)
        _invalidation_generation += 1
        _clear_flights_for_pattern_locked(pattern)
        return count


def reset_flight_state_internal() -> None:
    """Test helper: clear all process-local coalescing/stale state."""
    global _invalidation_generation
    with _flight_lock:
        _invalidation_generation += 1
        _async_inflight.clear()
        _sync_inflight.clear()
        _swr_meta.clear()


def pending_background_tasks() -> int:
    """Number of in-flight background refreshes (observability/tests)."""
    return len(_background_tasks)


def cached(
    ttl: Optional[int] = None,
    prefix: Optional[str] = None,
    key_builder: Optional[Callable[..., str]] = None,
    skip_cache_if: Optional[Callable[..., bool]] = None,
    *,
    l1_ttl: Optional[int] = None,
    single_flight: bool = False,
    stale_while_revalidate: bool = False,
    stale_ttl: Optional[int] = None,
    cross_worker_flight: bool = False,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator to cache function results in Valkey with in-memory fallback.

    Args:
        ttl: Time-to-live in seconds. Defaults to cache TTL from config.
        prefix: Custom key prefix. Defaults to function name.
        key_builder: Custom function to build cache key from arguments.
        skip_cache_if: Function that returns True to skip caching for this call.
        l1_ttl: When set, enable a bounded process-local (L1) read-through tier
            that is checked *before* Valkey. Warm requests avoid the Valkey
            round-trip entirely. The local entry lives at most ``l1_ttl``
            seconds, never longer than ``ttl``, and never longer than the hard
            ``_L1_MAX_TTL_SECONDS`` ceiling -- bounding stale reads after
            another worker invalidates/refreshes the shared entry even when a
            large TTL is configured. Callers MUST key the entry per credential
            (e.g. via ``authenticated_cache_key``) so one credential's private
            response is never served from another's L1 entry. Default ``None``
            keeps the legacy Valkey-first behaviour for every other cached
            route.
        single_flight: Opt-in. Coalesce concurrent misses for the same key into
            one computation; the other callers await the leader's result (or
            the same exception). Keyed by the credential-partitioned cache key,
            so no two credentials share a result. Default ``False``.
        stale_while_revalidate: Opt-in. Requires ``l1_ttl``. When a local entry
            is past its fresh deadline but still within a *bounded* stale
            window, serve it immediately and schedule a single background
            refresh. The window is ``stale_ttl`` (default 5s) capped by the hard
            ``_SWR_MAX_STALE_SECONDS`` ceiling. Invalidation drops the stale
            copy and any in-flight refresh. Default ``False``.
        stale_ttl: Stale window in seconds for ``stale_while_revalidate``;
            bounded by ``_SWR_MAX_STALE_SECONDS``. Ignored unless SWR is on.
        cross_worker_flight: Opt-in. On a shared-cache miss, take a bounded,
            token-guarded claim on the shared backend before recomputing so only
            one worker in the fleet computes the value. Other workers wait for
            the claim (bounded) and reuse the value it published; the claim is
            released on every exit path. Takes precedence over ``single_flight``.
            Default ``False``.

    When applied to a method (first parameter named ``self``/``cls``), the
    bound instance is excluded from the default cache key so that cache
    entries are shared across instances instead of being pinned to one
    object's memory address. Custom ``key_builder`` callables always receive
    the full original arguments.
    """
    if stale_while_revalidate and l1_ttl is None:
        raise ValueError(
            "stale_while_revalidate requires l1_ttl: a local stale copy is "
            "needed to serve a value while the background refresh runs"
        )

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        is_async = inspect.iscoroutinefunction(func)
        # Bound-method detection happens once, at decoration time.
        _drop_first = _drops_first_arg(func)

        def _key_args(args: tuple) -> tuple:
            if _drop_first and args:
                return args[1:]
            return args

        def _local_ttl() -> int:
            """Bounded L1 lifetime; never outlives the shared Valkey entry.

            For opt-in routes the lifetime is capped three ways: by ``l1_ttl``,
            by the shared ``ttl``, and by an absolute hard ceiling. The hard
            ceiling is what bounds cross-worker staleness when someone asks
            for a very long TTL. Default (non-opt-in) routes keep the full
            ``ttl`` so their fallback-tier behaviour is unchanged.
            """
            cache_ttl = ttl if ttl is not None else default_cache_ttl()
            if l1_ttl is None:
                return cache_ttl
            return min(cache_ttl, l1_ttl, _L1_MAX_TTL_SECONDS)

        def _swr_window() -> int:
            requested = (
                stale_ttl if stale_ttl is not None else _SWR_DEFAULT_STALE_SECONDS
            )
            return max(1, min(requested, _SWR_MAX_STALE_SECONDS))

        def _read_local(cache_key: str, check_local: bool) -> Tuple[str, Any]:
            """Return ``(kind, value)`` from the local tier.

            ``kind`` is one of ``fresh``, ``stale`` (SWR only), or ``miss``.
            ``check_local`` is False on the legacy Valkey-first path (no opt-in
            L1 while the backend is healthy), which must not read the fallback
            copy and serve a value a different worker has since refreshed.
            """
            if not check_local:
                return "miss", None
            if stale_while_revalidate:
                # Only SWR bookkeeping needs the process-wide flight lock.
                # Taking it unconditionally serialised every warm L1 hit on
                # every route behind writers that hold it for a whole L1 store
                # (or a pattern-invalidation scan), even though non-SWR routes
                # never read or write ``_swr_meta``.
                with _flight_lock:
                    meta = _swr_meta.get(cache_key)
            else:
                meta = None
            value = mem_cache_get(cache_key)
            if value is None:
                if meta is not None:
                    with _flight_lock:
                        _swr_meta.pop(cache_key, None)
                return "miss", None
            if meta is not None:
                now = time.time()
                if now < meta[0]:
                    return "fresh", reconstruct_object(value)
                if now < meta[1]:
                    return "stale", reconstruct_object(value)
                # Past the stale ceiling: drop the bookkeeping and treat as a
                # full miss (mem_cache_get has also expired the value itself).
                with _flight_lock:
                    _swr_meta.pop(cache_key, None)
                return "miss", None
            return "fresh", reconstruct_object(value)

        def _store(
            cache_key: str, serializable: Any, gen: int, *, write_shared: bool = True
        ) -> bool:
            """Write through to Valkey and the local tier.

            Returns False (without writing) if an invalidation happened after
            ``gen`` was captured, so a refresh cannot resurrect stale data.

            ``write_shared`` is False ONLY on a shared-cache hit, where the sole
            intent is to warm this worker's local L1 copy (so lookups survive a
            later backend outage). Re-writing the shared key on a hit would
            reset its TTL on every read, turning a fixed-TTL cache into a
            never-expiring sliding window: a hot key whose source changed but
            whose invalidation raced or failed would serve stale data fleet-wide
            forever. The shared TTL is absolute -- installed only by a real
            (re)compute write.

            Every L1 copy this helper installs also records shared-backed
            provenance in ``operations`` (the registry ``cache_get`` /
            ``cache_get_many`` consult), exactly as ``cache_set`` /
            ``cache_set_many`` do for their writes and hits: a real compute
            write that landed shared marks the key, a shared-hit warm
            (``write_shared=False``) marks it too (the value definitively
            came from the shared tier), and a compute write that never
            reached the shared tier (no client, unavailable, or broker
            error) clears any earlier mark because the L1 copy is
            local-only. Without this, a sibling worker invalidating the
            shared key could not evict this worker's decorator-mirrored L1
            copy through the ``cache_get`` fall-through.
            """
            # Lazy import: operations imports this module at its top level,
            # so the provenance registry cannot be imported here at module
            # load. Resolved before any lock is taken (and re-resolved per
            # call, so test doubles patching operations see the current
            # functions).
            from .operations import _clear_shared_backed, _mark_shared_backed

            with _flight_lock:
                if gen != _invalidation_generation:
                    return False

            stored_shared = False
            cache_ttl = ttl if ttl is not None else default_cache_ttl()
            if write_shared:
                # Resolve the backend here rather than capturing wrapper
                # locals: this helper also runs inside background refresh
                # tasks.
                store_client = get_client()
                store_ready = store_client is not None and is_available()
                if store_ready:
                    assert store_client is not None
                    try:
                        store_client.set_json(
                            cache_key,
                            cast(JsonSerializable, serializable),
                            ttl=cache_ttl,
                        )
                        stored_shared = True
                    except ValkeyOperationError as e:
                        _cache_stats["errors"] += 1
                        logger.warning(f"Failed to cache result for {cache_key}: {e}")

            now = time.time()
            local_ttl = _local_ttl()
            if stale_while_revalidate:
                fresh = now + local_ttl
                stale = fresh + _swr_window()
                local_expiry = max(1, int(math.ceil(stale - now)))
            else:
                fresh = stale = 0.0
                local_expiry = local_ttl

            with _flight_lock:
                if gen != _invalidation_generation:
                    return False
                mem_cache_set(cache_key, serializable, local_expiry)
                # Provenance for the L1 copy just installed (see docstring):
                # shared-backed when the value landed shared or was read
                # from shared; local-only (clear any earlier mark) when a
                # compute write never reached the shared tier.
                if stored_shared or not write_shared:
                    _mark_shared_backed(cache_key)
                else:
                    _clear_shared_backed(cache_key)
                if stale_while_revalidate:
                    # Refresh recency, then enforce the secondary registry cap
                    # on the write path (same discipline as the L1 tier and the
                    # rate-limit lock pool). O(1) amortised: no full scan of the
                    # registry on the hot cache-write path.
                    _swr_meta.pop(cache_key, None)
                    _swr_meta[cache_key] = (fresh, stale)
                    while len(_swr_meta) > _SWR_META_MAX_ENTRIES:
                        _swr_meta.pop(next(iter(_swr_meta)))
            return True

        # --- cross-worker coalescing ----------------------------------------
        async def _plain_compute_async(
            cache_key: str, gen: int, call_args: tuple, call_kwargs: dict
        ) -> Any:
            async_func = cast(Callable[..., Awaitable[Any]], func)
            result = await async_func(*call_args, **call_kwargs)
            _store(cache_key, ensure_serializable(result), gen)
            return result

        def _plain_compute_sync(
            cache_key: str, gen: int, call_args: tuple, call_kwargs: dict
        ) -> Any:
            result = func(*call_args, **call_kwargs)
            _store(cache_key, ensure_serializable(result), gen)
            return result

        def _claim_ops(async_mode: bool) -> Tuple[Any, Any]:
            """Return ``(acquire, release)`` claim callables, or ``(None, None)``.

            A client without the distributed-lock mixin (or an unavailable
            backend) cannot coalesce across workers; callers then take the
            ordinary compute path, which still returns correct data (fail
            closed: no value is invented and no unbounded data is served).
            """
            client = get_client()
            if client is None or not is_available():
                return None, None
            if async_mode:
                acq = getattr(client, "aacquire_lock", None)
                rel = getattr(client, "arelease_lock", None)
            else:
                acq = getattr(client, "acquire_lock", None)
                rel = getattr(client, "release_lock", None)
            if callable(acq) and callable(rel):
                return acq, rel
            return None, None

        def _reuse_if_published(cache_key: str, gen: int) -> Any:
            """Return a value another worker published, or the MISS sentinel.

            The bounded shared copy is also written to this worker's L1 (never
            back to the shared tier), so a refresh that adopts a sibling's
            value leaves the local copy fresh instead of stale -- otherwise the
            very next request would schedule another refresh.
            """
            _, bounded = _shared_read(cache_key)
            if bounded is None:
                return _CROSS_WORKER_MISS
            _store(cache_key, bounded, gen, write_shared=False)
            _cache_stats["hits"] += 1
            logger.debug(f"CACHE HIT (cross-worker flight): {cache_key}")
            return reconstruct_object(bounded)

        async def _cross_worker_compute_async(
            cache_key: str, gen: int, call_args: tuple, call_kwargs: dict
        ) -> Any:
            acq, rel = _claim_ops(async_mode=True)
            if acq is None:
                return await _plain_compute_async(
                    cache_key, gen, call_args, call_kwargs
                )
            claim_ttl, wait_timeout = _cross_worker_windows()
            claim_key = _cross_worker_claim_key(cache_key)
            try:
                token = await acq(
                    claim_key,
                    timeout=wait_timeout,
                    lock_timeout=claim_ttl * 1000,
                )
            except Exception as e:  # a backend refusal must not break a request
                logger.debug(f"Cross-worker claim failed for {cache_key}: {e}")
                token = None
            if not token:
                # Bounded wait expired: another worker may have published while
                # we queued. Reuse that value, else compute locally. Never serve
                # an unbounded/oversized peer value (fail closed).
                reused = _reuse_if_published(cache_key, gen)
                if reused is not _CROSS_WORKER_MISS:
                    return reused
                return await _plain_compute_async(
                    cache_key, gen, call_args, call_kwargs
                )
            try:
                # A leader that finished while we waited may have published
                # already; reuse it instead of recomputing.
                reused = _reuse_if_published(cache_key, gen)
                if reused is not _CROSS_WORKER_MISS:
                    return reused
                return await _plain_compute_async(
                    cache_key, gen, call_args, call_kwargs
                )
            finally:
                # Release on success, compute error, store error, cancellation.
                # The backend's token guard stops a stale holder from freeing a
                # claim another worker re-acquired after TTL expiry.
                try:
                    await rel(claim_key, token)
                except Exception as e:
                    logger.debug(
                        f"Cross-worker claim release failed for {cache_key}: {e}"
                    )

        def _cross_worker_compute_sync(
            cache_key: str, gen: int, call_args: tuple, call_kwargs: dict
        ) -> Any:
            acq, rel = _claim_ops(async_mode=False)
            if acq is None:
                return _plain_compute_sync(cache_key, gen, call_args, call_kwargs)
            claim_ttl, wait_timeout = _cross_worker_windows()
            claim_key = _cross_worker_claim_key(cache_key)
            try:
                token = acq(
                    claim_key,
                    timeout=wait_timeout,
                    lock_timeout=claim_ttl * 1000,
                )
            except Exception as e:
                logger.debug(f"Cross-worker claim failed for {cache_key}: {e}")
                token = None
            if not token:
                reused = _reuse_if_published(cache_key, gen)
                if reused is not _CROSS_WORKER_MISS:
                    return reused
                return _plain_compute_sync(cache_key, gen, call_args, call_kwargs)
            try:
                reused = _reuse_if_published(cache_key, gen)
                if reused is not _CROSS_WORKER_MISS:
                    return reused
                return _plain_compute_sync(cache_key, gen, call_args, call_kwargs)
            finally:
                try:
                    rel(claim_key, token)
                except Exception as e:
                    logger.debug(
                        f"Cross-worker claim release failed for {cache_key}: {e}"
                    )

        # --- async paths ---------------------------------------------------

        async def _compute_async(
            cache_key: str,
            fut: asyncio.Future,
            gen: int,
            call_args: tuple,
            call_kwargs: dict,
        ) -> None:
            """Leader compute for a shared async future (cold or refresh).

            A stale-while-revalidate refresh goes through the same fleet-wide
            claim as a cold miss when ``cross_worker_flight`` is enabled:
            otherwise every worker holding a stale L1 copy recomputes the key
            at once, which is precisely the stampede the claim exists to stop.
            """
            try:
                if cross_worker_flight:
                    result = await _cross_worker_compute_async(
                        cache_key, gen, call_args, call_kwargs
                    )
                else:
                    async_func = cast(Callable[..., Awaitable[Any]], func)
                    result = await async_func(*call_args, **call_kwargs)
                    serializable = ensure_serializable(result)
                    _store(cache_key, serializable, gen)
                if not fut.done():
                    fut.set_result(result)
            except asyncio.CancelledError:
                # The leader was cancelled (e.g. loop shutdown): release every
                # waiter instead of leaving them blocked on a pending future.
                if not fut.done():
                    fut.cancel()
                raise
            except BaseException as exc:  # noqa: BLE001 - propagate to every waiter
                if not fut.done():
                    fut.set_exception(exc)
            finally:
                with _flight_lock:
                    if _async_inflight.get(cache_key) is fut:
                        _async_inflight.pop(cache_key, None)

        def _async_flight(cache_key: str, gen: int) -> Tuple[asyncio.Future, bool]:
            """Get (or create) the shared future for ``cache_key``."""
            with _flight_lock:
                fut = _async_inflight.get(cache_key)
                if fut is not None:
                    return fut, False
                fut = asyncio.get_running_loop().create_future()
                # Consume a possible exception so a cancelled leader does not
                # leave an "exception was never retrieved" warning behind.
                fut.add_done_callback(
                    lambda f: f.exception() if not f.cancelled() else None
                )
                _async_inflight[cache_key] = fut
                return fut, True

        def _schedule_async_refresh(
            cache_key: str, gen: int, call_args: tuple, call_kwargs: dict
        ) -> None:
            fut, leader = _async_flight(cache_key, gen)
            if leader:
                _track_task(
                    asyncio.get_running_loop().create_task(
                        _compute_async(cache_key, fut, gen, call_args, call_kwargs)
                    )
                )

        @wraps(func)
        async def async_wrapper(*args, **kwargs) -> Any:
            global _cache_stats

            if skip_cache_if and skip_cache_if(*args, **kwargs):
                async_func = cast(Callable[..., Awaitable[Any]], func)
                return await async_func(*args, **kwargs)

            client = get_client()
            valkey_ready = client is not None and is_available()
            gen = _invalidation_generation

            key_prefix = prefix or f"cache:{func.__module__}.{func.__name__}"
            if key_builder:
                cache_key = key_builder(*args, **kwargs)
            else:
                cache_key = generate_cache_key(key_prefix, *_key_args(args), **kwargs)

            kind, value = _read_local(cache_key, l1_ttl is not None or not valkey_ready)
            if kind == "fresh":
                _cache_stats["hits"] += 1
                logger.debug(f"CACHE HIT (Memory L1): {cache_key}")
                return value
            if kind == "stale":
                _cache_stats["hits"] += 1
                logger.debug(f"CACHE HIT (Memory L1 stale): {cache_key}")
                _schedule_async_refresh(cache_key, gen, args, kwargs)
                return value

            if valkey_ready:
                had_value, bounded = _shared_read(cache_key)
                if bounded is not None:
                    _cache_stats["hits"] += 1
                    logger.debug(f"CACHE HIT (Valkey): {cache_key}")
                    # Warm ONLY this worker's local L1 so lookups still
                    # succeed from memory if Valkey goes down after this
                    # hit. Never re-write the shared key here: that would
                    # reset its TTL on every read (hot keys never expire).
                    _store(cache_key, bounded, gen, write_shared=False)
                    return reconstruct_object(bounded)
                if had_value:
                    # A value existed but violated the bounds: count it as an
                    # error and fall through to recompute fail-closed.
                    _cache_stats["errors"] += 1
                    logger.warning(
                        "Refusing unbounded shared cache value; "
                        "rejected oversized/malformed value "
                        f"for {cache_key}"
                    )

            _cache_stats["misses"] += 1
            logger.debug(f"CACHE MISS: {cache_key}")

            if cross_worker_flight:
                return await _cross_worker_compute_async(cache_key, gen, args, kwargs)

            if single_flight:
                fut, leader = _async_flight(cache_key, gen)
                if leader:
                    _track_task(
                        asyncio.get_running_loop().create_task(
                            _compute_async(cache_key, fut, gen, args, kwargs)
                        )
                    )
                return await fut

            async_func = cast(Callable[..., Awaitable[Any]], func)
            result = await async_func(*args, **kwargs)
            serializable_result = ensure_serializable(result)
            _store(cache_key, serializable_result, gen)
            return result

        # --- sync paths ----------------------------------------------------

        def _compute_sync(
            cache_key: str,
            flight: _SyncFlight,
            gen: int,
            call_args: tuple,
            call_kwargs: dict,
        ) -> None:
            try:
                if cross_worker_flight:
                    # Same fleet-wide claim as the async refresh path: a
                    # stale L1 copy must not make every worker recompute.
                    result = _cross_worker_compute_sync(
                        cache_key, gen, call_args, call_kwargs
                    )
                else:
                    result = func(*call_args, **call_kwargs)
                    serializable = ensure_serializable(result)
                    _store(cache_key, serializable, gen)
                flight.result = result
            except BaseException as exc:  # noqa: BLE001 - propagate to waiters
                flight.error = exc
            finally:
                flight.done.set()
                with _flight_lock:
                    if _sync_inflight.get(cache_key) is flight:
                        _sync_inflight.pop(cache_key, None)

        def _sync_flight(cache_key: str) -> Tuple[_SyncFlight, bool]:
            with _flight_lock:
                flight = _sync_inflight.get(cache_key)
                if flight is not None:
                    return flight, False
                flight = _SyncFlight()
                _sync_inflight[cache_key] = flight
                return flight, True

        def _schedule_sync_refresh(
            cache_key: str, gen: int, call_args: tuple, call_kwargs: dict
        ) -> None:
            flight, leader = _sync_flight(cache_key)
            if leader:
                threading.Thread(
                    target=_compute_sync,
                    args=(cache_key, flight, gen, call_args, call_kwargs),
                    daemon=True,
                ).start()

        @wraps(func)
        def wrapper(*args, **kwargs) -> Any:
            global _cache_stats

            if skip_cache_if and skip_cache_if(*args, **kwargs):
                return func(*args, **kwargs)

            client = get_client()
            valkey_ready = client is not None and is_available()
            gen = _invalidation_generation

            key_prefix = prefix or f"cache:{func.__module__}.{func.__name__}"
            if key_builder:
                cache_key = key_builder(*args, **kwargs)
            else:
                cache_key = generate_cache_key(key_prefix, *_key_args(args), **kwargs)

            kind, value = _read_local(cache_key, l1_ttl is not None or not valkey_ready)
            if kind == "fresh":
                _cache_stats["hits"] += 1
                logger.debug(f"CACHE HIT (Memory L1): {cache_key}")
                return value
            if kind == "stale":
                _cache_stats["hits"] += 1
                logger.debug(f"CACHE HIT (Memory L1 stale): {cache_key}")
                _schedule_sync_refresh(cache_key, gen, args, kwargs)
                return value

            if valkey_ready:
                had_value, bounded = _shared_read(cache_key)
                if bounded is not None:
                    _cache_stats["hits"] += 1
                    logger.debug(f"CACHE HIT (Valkey): {cache_key}")
                    # Warm ONLY this worker's local L1 so lookups still
                    # succeed from memory if Valkey goes down after this
                    # hit. Never re-write the shared key here: that would
                    # reset its TTL on every read (hot keys never expire).
                    _store(cache_key, bounded, gen, write_shared=False)
                    return reconstruct_object(bounded)
                if had_value:
                    # A value existed but violated the bounds: count it as an
                    # error and fall through to recompute fail-closed.
                    _cache_stats["errors"] += 1
                    logger.warning(
                        "Refusing unbounded shared cache value; "
                        "rejected oversized/malformed value "
                        f"for {cache_key}"
                    )

            _cache_stats["misses"] += 1
            logger.debug(f"CACHE MISS: {cache_key}")

            if cross_worker_flight:
                return _cross_worker_compute_sync(cache_key, gen, args, kwargs)

            if single_flight:
                flight, leader = _sync_flight(cache_key)
                if leader:
                    _compute_sync(cache_key, flight, gen, args, kwargs)
                flight.done.wait()
                if flight.error is not None:
                    raise flight.error
                return flight.result

            result = func(*args, **kwargs)
            serializable_result = ensure_serializable(result)
            _store(cache_key, serializable_result, gen)
            return result

        final_wrapper = async_wrapper if is_async else wrapper

        wrapper_any = cast(Any, final_wrapper)
        wrapper_any.cache_key_prefix = (
            prefix or f"cache:{func.__module__}.{func.__name__}"
        )

        def _is_bound_instance(arg: Any) -> bool:
            """True when ``arg`` is the instance the decorated method binds.

            ``invalidate`` is reachable both as
            ``instance.method.invalidate(...)`` (the bound form: ``self`` is
            absent from the arguments) and as
            ``Class.method.invalidate(instance, ...)`` (``self`` explicit).
            Dropping the first argument unconditionally assumed the latter, so
            the bound form -- the only form used in production -- hashed the
            *second* argument, or nothing at all, and evicted a key that never
            existed.
            """
            try:
                bound = getattr(arg, func.__name__, None)
            except Exception:
                return False
            owner = getattr(bound, "__func__", None)
            if owner is final_wrapper:
                return True
            # ``functools.wraps``-based wrappers (e.g. the strict id readers in
            # the relationships manager) copy ``invalidate`` onto their own
            # function, so the owner is not ``final_wrapper`` but still
            # carries this exact invalidator.
            return getattr(owner, "invalidate", None) is _invalidate

        def _invalidate(*args: Any, **kwargs: Any) -> int:
            """Evict this call's cached entry and every variant of it.

            One logical value can be filed under several keys that share the
            base key as a prefix (``user_servers:int:<uid>`` for the default
            page vs ``user_servers:int:<uid>:limit:int:<n>`` for an explicit
            one), so the base key's ``:*`` namespace is cleared too and a
            variant added later cannot be missed.
            """
            if key_builder:
                base_key = key_builder(*args, **kwargs)
            else:
                call_args = args
                if _drop_first and args and _is_bound_instance(args[0]):
                    call_args = args[1:]
                base_key = generate_cache_key(
                    wrapper_any.cache_key_prefix, *call_args, **kwargs
                )
            from .operations import cache_delete, invalidate_key_and_variants

            if base_key == wrapper_any.cache_key_prefix:
                # No argument made it into the key: sweeping the namespace
                # would evict every caller's entry, not just this one.
                return int(bool(cache_delete(base_key)))
            return invalidate_key_and_variants(base_key)

        wrapper_any.invalidate = _invalidate

        return final_wrapper

    return decorator


def get_cache_stats() -> dict:
    """Get cache statistics dict (mutable reference for internal use)."""
    return _cache_stats


def reset_cache_stats_internal() -> None:
    """Reset internal cache statistics."""
    global _cache_stats
    _cache_stats = {"hits": 0, "misses": 0, "errors": 0}


def invalidate_cached(key: str) -> bool:
    """Invalidate a cached value."""
    from .operations import cache_delete as _cache_delete

    return _cache_delete(key)
