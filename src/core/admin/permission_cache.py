"""Bounded, db-scoped cache for admin role-hierarchy position lookups.

``get_admin_max_position`` is the hottest remaining role query in the admin
authorization path: ``can_manage_admin`` resolves the actor and the target
(two queries), ``can_manage_role`` resolves the actor again, and a single
management request may repeat those checks for several targets.  The rows are
fixed for the lifetime of a request, so this module memoises
``(db, admin_id) -> max(position)`` for a short window.

Security invariants (a stale *higher* position is a stale grant):

* The cache is keyed by a monotonic token tied to the backing database object
  (``WeakKeyDictionary``), so a fresh/repointed database can never observe
  another database's cached positions.  The configured DB path is folded in as
  a secondary guard where available.
* Entries carry a short TTL and the store is size-bounded with expired/oldest
  eviction, so even a missed invalidation cannot serve a revoked position for
  longer than :data:`DEFAULT_TTL_SECONDS`.
* Every privilege mutation drops the whole store through
  ``permissions.invalidate_admin_permission_caches`` (the single choke point
  driven by ``log_admin_action``).  A revocation therefore takes effect on the
  very next authorization decision in the same request.
* Values are produced by a caller-supplied loader that fails closed (returns
  ``0`` on error / no roles).  Nothing is ever synthesised into a grant.
* **Cold misses coalesce** -- concurrent callers for the same ``(db, admin_id)``
  key share one authoritative load instead of each re-running the aggregate
  (a thundering herd after a privilege mutation or a TTL rollover).  The
  in-flight registry is keyed by the *same* db-scoped, admin-id key as the
  entries, so one admin/credential's position can never be shared with another.
  A failed load is shared as an error but never cached, so callers fail closed.
* A load that spans an invalidation is retried against the new state (up to
  :data:`_MAX_LOAD_ATTEMPTS` times) instead of being written back with a fresh
  TTL, so a late result cannot resurrect a revoked position.
"""

from __future__ import annotations

import itertools
import threading
import time
import weakref
from typing import Any, Callable

_LOCK = threading.Lock()
_TOKEN_LOCK = threading.Lock()

# Monotonic invalidation barrier. A loader that starts before a privilege
# mutation can finish after it; without this generation its pre-revocation
# result would be written back with a fresh TTL and keep granting the revoked
# position. Bumped under ``_LOCK`` on every invalidation. The lookup both
# discards a stale write and retries the load when the generation moves.
_GENERATION = 0

# A loader that keeps losing the race against invalidations is returned
# uncached after a few attempts rather than retried forever.
_MAX_LOAD_ATTEMPTS = 3

# A stable, collision-free identity per database object.  Weak keys mean a
# collected/replaced db cannot keep its token (or cached rows) alive.
_DB_TOKENS: "weakref.WeakKeyDictionary[Any, int]" = weakref.WeakKeyDictionary()
_TOKEN_COUNTER = itertools.count(1)

# (db token, db path, admin id) -> (expiry, max position)
_ENTRIES: dict[tuple[Any, ...], tuple[float, int]] = {}
_MAX_ENTRIES = 512

# Per-key single-flight state. On a cold miss one caller becomes the leader and
# runs the (expensive) aggregate while every concurrent caller for the *exact*
# same key waits on one shared outcome (value or exception) rather than each
# repeating it. The registry is keyed by the same db-scoped, admin-id tuple as
# ``_ENTRIES``, so coalescing can never cross a database or admin boundary. It
# is bounded: past ``_MAX_INFLIGHT`` distinct keys a caller loads independently
# rather than growing waiter state without limit. ``_GENERATION`` is bumped on
# invalidation so a load that began before a privilege mutation cannot write a
# now-stale position back into the freshly cleared cache, and is retried under
# the new generation by the leader before that result is shared.
_MAX_INFLIGHT = 64


class _Flight:
    """One shared outcome for concurrent cold callers of a single key."""

    __slots__ = ("event", "value", "error")

    def __init__(self) -> None:
        self.event = threading.Event()
        self.value: Any = None
        self.error: BaseException | None = None


_INFLIGHT: dict[tuple[Any, ...], _Flight] = {}

DEFAULT_TTL_SECONDS = 1.0


def _db_identity(db: Any) -> tuple[Any, Any]:
    """Return a stable identity for ``db`` without caching any row data."""
    path = None
    cfg = getattr(db, "config", None)
    if isinstance(cfg, dict):
        path = cfg.get("path")
    try:
        with _TOKEN_LOCK:
            token = _DB_TOKENS.get(db)
            if token is None:
                token = next(_TOKEN_COUNTER)
                _DB_TOKENS[db] = token
    except TypeError:
        # Unhashable / non-weakrefable double: fall back to identity. The TTL
        # bounds the window in which an id could be recycled.
        token = id(db)
    return (token, path)


def _make_key(db: Any, admin_id: int) -> tuple[Any, ...]:
    token, path = _db_identity(db)
    return (token, path, admin_id)


def get_cached_max_position(
    db: Any,
    admin_id: int,
    loader: Callable[[], int],
    ttl: float = DEFAULT_TTL_SECONDS,
) -> int:
    """Return ``admin_id``'s max role position, loading and caching on a miss.

    ``loader`` performs the actual (fail-closed) database read.  The TTL and
    size bound keep the store finite; invalidations are handled separately by
    :func:`invalidate_position_cache`. A load that spans an invalidation is
    retried against the new state, so a late write cannot resurrect a revoked
    position with a fresh TTL.

    Concurrent cold callers for the same key are coalesced onto one load: the
    leader runs ``loader`` outside the lock while the rest wait on a shared
    outcome.  The key already carries the database scope and admin id, so
    coalescing cannot cross a privilege boundary.  A failed load is shared as
    an error but never cached, so the next call retries and callers fail closed.
    """
    global _GENERATION

    key = _make_key(db, admin_id)
    leader = False
    flight: _Flight | None = None

    with _LOCK:
        now = time.monotonic()
        entry = _ENTRIES.get(key)
        if entry is not None and entry[0] > now:
            return entry[1]

        flight = _INFLIGHT.get(key)
        if flight is not None:
            leader = False  # join the in-flight leader for this exact key
        elif len(_INFLIGHT) >= _MAX_INFLIGHT:
            # Bounded fallback: load independently rather than letting a flood
            # of distinct keys grow the waiter registry without limit.
            leader, flight = True, None
        else:
            flight = _Flight()
            _INFLIGHT[key] = flight
            leader = True

    if not leader:
        # Always released by the leader on success or failure.
        assert flight is not None
        flight.event.wait()
        if flight.error is not None:
            raise flight.error
        return flight.value

    value = 0
    try:
        for _ in range(_MAX_LOAD_ATTEMPTS):
            now = time.monotonic()
            with _LOCK:
                # A concurrent leader may have filled this key while we waited
                # on the lock or retried: prefer a warm, unexpired result.
                entry = _ENTRIES.get(key)
                if entry is not None and entry[0] > now:
                    value = entry[1]
                    break
                # Capture the barrier with the miss, before the (slow) load.
                gen = _GENERATION

            value = loader()

            with _LOCK:
                if gen != _GENERATION:
                    # A privilege mutation committed while the row was being
                    # read. This value reflects the revoked state; retry the
                    # lookup under the new generation instead of caching it
                    # with a fresh TTL.  Do not let a fresh caller join this
                    # now-stale flight either (invalidation clears _INFLIGHT).
                    continue
                if len(_ENTRIES) >= _MAX_ENTRIES:
                    for stale in [k for k, (exp, _) in _ENTRIES.items() if exp <= now]:
                        _ENTRIES.pop(stale, None)
                    while len(_ENTRIES) >= _MAX_ENTRIES:
                        oldest = min(_ENTRIES, key=lambda k: _ENTRIES[k][0])
                        _ENTRIES.pop(oldest, None)
                _ENTRIES[key] = (now + ttl, value)
                break
        # Repeated invalidations: return the last fail-closed value, but never
        # let a verdict resolved across a revocation become a warm cache entry.
    except BaseException as exc:
        if flight is not None:
            with _LOCK:
                flight.error = exc
                if _INFLIGHT.get(key) is flight:
                    _INFLIGHT.pop(key, None)
            flight.event.set()
        raise
    else:
        if flight is not None:
            with _LOCK:
                flight.value = value
                if _INFLIGHT.get(key) is flight:
                    _INFLIGHT.pop(key, None)
            flight.event.set()
        return value


def invalidate_position_cache() -> None:
    """Drop every cached position (called after a privilege mutation).

    Also bump the generation and forget in-flight loads so a load that started
    before the mutation can neither be joined by a new caller nor write its
    now-stale position back afterwards: the leader retries it under the new
    generation. Leaders and waiters keep their own references and are still
    released when the load completes.
    """
    global _GENERATION
    with _LOCK:
        # Any load captured before this barrier must discard its result.
        _GENERATION += 1
        _ENTRIES.clear()
        _INFLIGHT.clear()


# Explicit alias used by tests / request-boundary tooling.
clear_position_cache = invalidate_position_cache
