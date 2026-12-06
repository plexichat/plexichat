"""Bounded, epoch-keyed L0 cache for the raw ``_is_member`` membership probe.

``MemberOpsMixin._is_member`` answers ``SELECT 1 FROM srv_members``.  It is the
membership half of every server-scoped authorization gate: ``get_channel``
(membership + ``channels.view``), ``get_channels``, ``get_members``,
``get_server`` and the role/onboarding handlers all call it, often several
times while resolving one request.  Unlike every other ``srv_members``-derived
read (member ids, shared audiences, member counts, member role rows), that
probe had no cache at all: each gate paid a fresh database round-trip even when
nothing about the membership had changed.

This module memoizes the boolean verdict in a bounded, process-local
:class:`~src.core.bounded_lru.BoundedLRU`.  Safety properties:

* **Bounded** -- hard entry/byte ceilings plus a short monotonic TTL.  A flood
  of distinct ``(server, user)`` pairs cannot grow it without bound, and a
  verdict can never be replayed past the TTL (the backstop for a write from
  another worker).
* **Complete decision identity** -- the key carries the database identity,
  server, user and the shared RBAC ``(server, user)`` epoch.  One member's
  verdict can never be served for another, and any role / membership /
  override / ownership mutation that bumps the epoch makes the old verdict
  unreachable immediately.
* **Fail closed** -- only explicitly loaded ``bool`` verdicts are cached.  A
  miss, an expired entry, a malformed value or any cache error returns the
  ``_MISS`` sentinel so the caller re-reads the authoritative table.  The cache
  never synthesizes or widens a membership grant.
* **Shared invalidation funnel** -- ``invalidate_member_count_cache`` clears
  this namespace on every join / kick / ban / leave / temporary reaping, so a
  local revocation takes effect on the very next gate.
"""

from __future__ import annotations

from typing import Any

from src.core.bounded_lru import BoundedLRU

from ..channel_access_cache import get_channel_access_cache

#: Match the other process-local ``srv_members`` accelerators (10s): long enough
#: to collapse a request burst, short enough to bound cross-worker staleness.
MEMBER_PRESENCE_TTL_SECONDS = 10.0
MEMBER_PRESENCE_MAX_ENTRIES = 4096
MEMBER_PRESENCE_MAX_BYTES = 256 * 1024

#: Distinct from any cached value (always a ``bool``) so a cached "non-member"
#: verdict is a real hit rather than being mistaken for a miss.
_MISS = object()

_member_presence_cache = BoundedLRU(
    max_entries=MEMBER_PRESENCE_MAX_ENTRIES,
    max_bytes=MEMBER_PRESENCE_MAX_BYTES,
    ttl_seconds=MEMBER_PRESENCE_TTL_SECONDS,
)


def _cache_key(db: Any, server_id: Any, user_id: Any) -> tuple:
    """Full identity of a membership decision, including the RBAC epoch.

    The version is derived on every call, so a stale epoch can never be
    presented to reuse a pre-mutation verdict: after a bump the key simply
    changes and the old entry is unreachable.  ``id(db)`` keeps verdicts from
    distinct databases (including test doubles) in separate namespaces.
    """
    sid, uid = int(server_id), int(user_id)
    server_epoch, user_epoch = get_channel_access_cache().version(sid, uid)
    return (id(db), sid, uid, server_epoch, user_epoch)


def get_cached_is_member(db: Any, server_id: Any, user_id: Any) -> Any:
    """Return the cached membership verdict, or ``_MISS`` on a miss/error."""
    try:
        value = _member_presence_cache.get(_cache_key(db, server_id, user_id), _MISS)
    except Exception:  # pragma: no cover - defensive; never fail a gate open
        return _MISS
    # ``type(value) is bool`` rejects a corrupt entry and, notably, an int 1/0
    # that could otherwise be smuggled into a grant.
    if value is _MISS or type(value) is not bool:
        return _MISS
    return value


def prime_is_member(db: Any, server_id: Any, user_id: Any, verdict: Any) -> None:
    """Cache one authoritative membership verdict."""
    try:
        _member_presence_cache.set(_cache_key(db, server_id, user_id), bool(verdict))
    except Exception:  # pragma: no cover - cache is an accelerator only
        pass


def invalidate_member_presence_cache() -> None:
    """Drop every cached membership verdict (membership mutation funnel)."""
    _member_presence_cache.clear()


def member_presence_cache_stats() -> dict:
    """Counters and bound snapshot for regression tests and tooling."""
    return _member_presence_cache.stats()


__all__ = [
    "get_cached_is_member",
    "prime_is_member",
    "invalidate_member_presence_cache",
    "member_presence_cache_stats",
    "MEMBER_PRESENCE_TTL_SECONDS",
    "MEMBER_PRESENCE_MAX_ENTRIES",
    "MEMBER_PRESENCE_MAX_BYTES",
    "_MISS",
]
