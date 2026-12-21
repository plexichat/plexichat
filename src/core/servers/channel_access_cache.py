"""Bounded, role-version-keyed cache of channel-scoped permission decisions.

Why this exists
---------------
A single request that hydrates a channel's message list, resolves an event's
recipient audience, or fans out notifications performs the *same*
``has_permission(user, server, permission, channel)`` check many times: once to
gate ``get_channel`` (``channels.view``), once for ``messages.read``, again for
every poll-bearing message hydrated through ``get_poll``/``get_results``, and
again on each page of a paged read. Each check re-enters the permission resolver
and, on a cold permission snapshot, re-reads the owner, member roles and
channel overrides. The existing ``@cached(ttl=10, prefix="has_perm")`` tier is
TTL- and pattern-invalidated, which is slow to converge on an RBAC change and
does not express the decision's true identity.

This module memoizes the **boolean decision** for a channel-scoped permission
check for a short, version-bounded epoch. Its key is the complete decision
identity: ``(user, channel, permission, role-version)`` where ``role-version``
is a per-server/per-user epoch that is bumped by every role, membership,
override or ownership mutation. Consequences:

* **Bounded** — a fixed-size LRU with a hard TTL; retained decisions cannot grow
  without limit and cannot outlive the TTL.
* **Immediately invalidated** — a role/override/membership change bumps the
  relevant epoch, so every decision computed under the old permissions becomes
  unreachable at once (no stale grant can survive a revocation).
* **Keyed by the complete identity** — user, server, channel, permission and
  version are all in the key; a decision for one user/server/channel/permission
  can never be served for another, and a stale version can never be served for
  a fresh one.
* **Fail-closed** — only explicit booleans produced by the authoritative
  resolver are stored. A miss, an expired entry, or any cache error returns
  ``None`` so the caller recomputes from the source of truth. Cache failures
  never synthesize or widen a grant.

The cache holds *decisions*, never permission sets, and is shared process-wide
(it is keyed only by request-derived values, never by a credential or token).
"""

from __future__ import annotations

import heapq
import threading
import time
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, Tuple

#: Distinct (user, channel, permission) triples touched by one request are few;
#: 2048 entries is ample for a busy process while keeping the LRU tightly bound.
DEFAULT_MAX_ENTRIES = 2048

#: Defence in depth on top of version invalidation: even if an invalidation hook
#: is missed, no decision can be replayed past this window. Matches the existing
#: ``has_perm`` tier so time-based changes (timeout expiry) propagate on the
#: same cadence as before.
DEFAULT_TTL_SECONDS = 10.0

#: Per-scope RBAC epochs are the other half of the cache identity. They used to
#: live in plain dicts that gained one entry per distinct server and per
#: distinct (server, user) that ever saw a mutation, with no eviction at all --
#: an unbounded, process-lifetime accumulation on the RBAC mutation path. Keep
#: them as hard-capped LRUs. Evicting an epoch is safe because epochs are drawn
#: from one process-wide monotonic high-water mark: a missing scope is bound to
#: the current high-water, which is always strictly greater than any epoch
#: previously handed out (see ``version`` / ``bump``), so a decision made under
#: an evicted epoch can never be revived.
DEFAULT_MAX_EPOCH_ENTRIES = 4096

_MISSING = object()

# (server_id, user_id, channel_id, permission, role_version)
# role_version is (server_epoch, user_epoch) -- two values drawn from one
# process-wide high-water mark, so the SAME pair can describe two different
# servers (every scope that never bumped binds to the same high-water). The
# server id is therefore part of the decision identity: relying on channel ids
# being globally unique would let a caller that pairs a channel with the wrong
# server id (or a restored/imported id space) replay one guild's verdict for
# another whenever the versions coincide.
_Key = Tuple[int, int, int, str, Tuple[int, int]]


# -- shared cross-node RBAC epochs -----------------------------------------
#
# The process-local epochs below are the local half of a decision's identity.
# On their own they are invisible to sibling workers: a role / membership /
# override revoked on worker A leaves worker B's warm decisions keyed to the
# OLD epoch, so B keeps granting access for the rest of the decision TTL.
# Every cache that folds ``version(server, user)`` into its key (soundboard
# verdicts, member-role rows, server owner, typing/gateway audiences, ...) has
# that same stale window.
#
# The shared store turns the epoch into a cross-node version: a bump advances
# two Valkey counters (server-wide and per-member) atomically, and readers
# fold those counters into the version they key on. A bump on ANY worker
# therefore retires the same key on every other worker as soon as its
# short-lived local mirror of the counter is refreshed. The mirror keeps the
# hot permission-check path free of a Valkey round-trip; its TTL is the only
# cross-node staleness window (not the full decision TTL). Failures contribute
# 0 -- the previous local-only behaviour -- never a widened grant.
_SHARED_EPOCH_MIRROR_TTL_SECONDS = 0.25
_SHARED_EPOCH_MIRROR_MAX_ENTRIES = 4096

#: Expiry for the shared ``rbac:epoch:*`` counters, re-armed on every bump.
#: The counters used to be permanent: one key per server plus one per
#: (server, user) that ever saw a role/membership/override mutation, with no
#: prune path at all -- a keyspace that only grew, even after the server or
#: member was deleted. A day of idleness is orders of magnitude beyond the
#: longest consumer cache TTL keyed by these epochs (10s: channel access
#: decisions, member-role rows, server owner, member presence, typing
#: audience), so an expired counter cannot revive a decision that is still
#: cached anywhere. A counter that moves backwards is already tolerated
#: (stale replica / FLUSHDB, see the high-water clamp); expiring is the same
#: bounded case, only predictable.
_SHARED_EPOCH_TTL_SECONDS = 24 * 60 * 60

# INCR every epoch key and arm its expiry in ONE atomic script. A worker that
# died between INCR and EXPIRE would leave exactly the permanent key this TTL
# exists to remove (the same failure the rate-limit counter script closes).
_EPOCH_BUMP_SCRIPT = """
local ttl = tonumber(ARGV[1])
local values = {}
for i = 1, #KEYS do
    values[i] = redis.call('INCR', KEYS[i])
    redis.call('EXPIRE', KEYS[i], ttl)
end
return values
"""


def _epoch_counter(value: Any) -> int:
    """Parse one epoch counter reply; reject fractional/garbage values.

    A fractional float must not truncate into a plausible epoch (mirrors the
    lock/lease verdicts), and a non-numeric reply is a backend fault rather
    than a zero that would silently re-enable revoked decisions.
    """
    if isinstance(value, bool):
        raise ValueError(f"unexpected RBAC epoch {value!r}")
    if isinstance(value, float) and not value.is_integer():
        raise ValueError(f"unexpected RBAC epoch {value!r}")
    if isinstance(value, (bytes, bytearray)):
        value = value.decode("ascii")
    return int(value)


class _ValkeySharedEpochStore:
    """Valkey-backed shared epoch counters with a short, bounded local mirror."""

    def __init__(
        self,
        clock: Optional[Callable[[], float]] = None,
        ttl_seconds: float = _SHARED_EPOCH_MIRROR_TTL_SECONDS,
    ) -> None:
        self._clock = clock or time.monotonic
        self._ttl = float(ttl_seconds)
        self._mirror: "OrderedDict[Tuple[int, Optional[int]], Tuple[Tuple[int, int], float]]" = OrderedDict()
        # Monotonic high-water per scope. A shared counter can move backwards
        # on a stale replica read or a Valkey restart/FLUSHDB. The only guard
        # used to live in one consumer's bounded LRU (``_shared_seen``): once
        # that scope was evicted the regression flowed straight into the
        # combined decision version, so a worker could treat stale permissions
        # as fresh. Clamp at the source instead -- never hand out an epoch
        # below one this worker has already observed.
        self._high_water: "OrderedDict[Tuple[int, Optional[int]], Tuple[int, int]]" = (
            OrderedDict()
        )
        self._lock = threading.RLock()

    def _client(self) -> Any:
        try:
            from src.core.database import get_valkey_client, valkey_available

            if not valkey_available():
                return None
            return get_valkey_client()
        except Exception:
            return None

    @staticmethod
    def _keys(sid: int, uid: Optional[int]) -> Tuple[str, Optional[str]]:
        return (
            f"rbac:epoch:s:{sid}",
            f"rbac:epoch:u:{sid}:{uid}" if uid is not None else None,
        )

    def _remember(
        self, scope: Tuple[int, Optional[int]], value: Tuple[int, int]
    ) -> None:
        with self._lock:
            self._mirror[scope] = (value, self._clock() + self._ttl)
            self._mirror.move_to_end(scope)
            while len(self._mirror) > _SHARED_EPOCH_MIRROR_MAX_ENTRIES:
                self._mirror.popitem(last=False)

    def _observe(
        self,
        scope: Tuple[int, Optional[int]],
        value: Tuple[int, int],
        *,
        advance: bool = False,
    ) -> Tuple[int, int]:
        """Clamp an observed counter to the per-scope high-water mark.

        Caller holds ``self._lock``. ``advance`` is used on the bump path so a
        backend that rewound (stale replica / FLUSHDB) still yields a strictly
        newer epoch instead of freezing the version at the old high-water.
        """
        prev = self._high_water.get(scope, (0, 0))
        s, u = value
        if advance:
            s = max(s, prev[0] + 1)
            if u:
                u = max(u, prev[1] + 1)
        else:
            s = max(s, prev[0])
            u = max(u, prev[1])
        clamped = (s, u)
        self._high_water[scope] = clamped
        self._high_water.move_to_end(scope)
        while len(self._high_water) > _SHARED_EPOCH_MIRROR_MAX_ENTRIES:
            self._high_water.popitem(last=False)
        return clamped

    def _bump_counters(self, client: Any, keys: List[str]) -> List[int]:
        """INCR ``keys`` and arm their TTL, atomically where the client can.

        The script path is one round trip and either applies every INCR with
        its EXPIRE or none of them. A script surface that rejects this script
        must not cost the cross-worker bump when the plain commands still
        work: repeating an INCR that did apply is harmless (epochs only need
        to move forward), so the fallback re-issues them one by one and arms
        the TTL best-effort -- a failed EXPIRE leaves a valid counter with a
        missing reclaim deadline, which the next bump repairs.
        """
        eval_lua = getattr(client, "eval_lua", None)
        if callable(eval_lua):
            try:
                raw = eval_lua(_EPOCH_BUMP_SCRIPT, keys, [_SHARED_EPOCH_TTL_SECONDS])
                values = list(raw) if isinstance(raw, (list, tuple)) else []
                if len(values) != len(keys):
                    raise ValueError(f"unexpected RBAC epoch reply {raw!r}")
                return [_epoch_counter(value) for value in values]
            except Exception:
                pass
        values = [int(client.incr(key)) for key in keys]
        expire = getattr(client, "expire", None)
        if callable(expire):
            for key in keys:
                try:
                    expire(key, _SHARED_EPOCH_TTL_SECONDS)
                except Exception:
                    pass
        return values

    def bump(self, sid: int, uid: Optional[int]) -> Tuple[int, int]:
        """Atomically advance the shared counters and return the new values."""
        client = self._client()
        if client is None:
            return (0, 0)
        try:
            scope = (int(sid), None if uid is None else int(uid))
            server_key, user_key = self._keys(scope[0], scope[1])
            keys = [server_key] if user_key is None else [server_key, user_key]
            values = self._bump_counters(client, keys)
            s = values[0]
            u = values[1] if user_key is not None else 0
            with self._lock:
                s, u = self._observe(scope, (s, u), advance=True)
            self._remember(scope, (s, u))
            return (s, u)
        except Exception:
            # A shared-store failure must never widen access: contribute 0 and
            # leave the local epoch (and decision TTL) as the backstop.
            return (0, 0)

    def read(self, sid: int, uid: Optional[int]) -> Tuple[int, int]:
        """Return a recent shared epoch for the scope, or ``(0, 0)``."""
        scope = (int(sid), None if uid is None else int(uid))
        now = self._clock()
        with self._lock:
            hit = self._mirror.get(scope)
            if hit is not None and hit[1] > now:
                return hit[0]
        client = self._client()
        if client is None:
            return (0, 0)
        try:
            server_key, user_key = self._keys(scope[0], scope[1])
            s = int(client.get(server_key) or 0)
            u = int(client.get(user_key) or 0) if user_key is not None else 0
            with self._lock:
                s, u = self._observe(scope, (s, u))
            self._remember(scope, (s, u))
            return (s, u)
        except Exception:
            return (0, 0)


class _LocalOnlySharedEpochStore:
    """Stand-in used when no shared backend is injected (single-process mode)."""

    def bump(self, sid: int, uid: Optional[int]) -> Tuple[int, int]:
        return (0, 0)

    def read(self, sid: int, uid: Optional[int]) -> Tuple[int, int]:
        return (0, 0)


class ChannelAccessCache:
    """Bounded LRU of channel-scoped permission decisions keyed by identity+version."""

    def __init__(
        self,
        max_entries: int = DEFAULT_MAX_ENTRIES,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        clock: Optional[Callable[[], float]] = None,
        max_epoch_entries: Optional[int] = None,
        shared_epochs: Optional[Any] = None,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._ttl = float(ttl_seconds)
        if self._ttl <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._clock = clock or time.monotonic
        # Injected shared epoch backend (tests / single-process mode). By
        # default use the Valkey-backed counters, which every worker sees.
        self._shared = (
            shared_epochs
            if shared_epochs is not None
            else _ValkeySharedEpochStore(clock=self._clock)
        )
        # Monotone combined-version high-water per scope. Guards against a
        # shared counter dropping (backend outage) reviving a stale key.
        self._shared_seen: OrderedDict[Tuple[int, Optional[int]], Tuple[int, int]] = (
            OrderedDict()
        )
        # Highest combined version any scope of a server has observed. A
        # server-wide bump must dominate EVERY user's clamped version for that
        # server, not just the last local epoch: a per-user bump can raise one
        # user's ``_shared_seen`` above it, and bumping only ``_epoch_seq`` by
        # one would then leave that user's warm decisions/role rows reachable.
        self._server_high_water: "OrderedDict[int, Tuple[int, int]]" = OrderedDict()
        self._entries: "OrderedDict[_Key, bool]" = OrderedDict()
        self._expires: Dict[_Key, float] = {}
        # Min-heap of (expiry, sequence, key) ordering decisions by deadline.
        # Reclaiming expired entries touches only those whose deadline actually
        # passed (O(k log n) for k expired), instead of scanning every resident
        # decision on every write. ``sequence`` breaks expiry ties so keys are
        # never compared with one another. Stale tuples left by a re-put or an
        # LRU eviction are discarded when their recorded deadline no longer
        # matches the live entry's (see ``_prune_locked``).
        self._expiry_heap: List[Tuple[float, int, _Key]] = []
        self._seq = 0
        # Epochs start at 0 and only ever increase. They are the bounded half
        # of the cache identity: one LRU entry per live server / (server,user)
        # scope, never one per scope ever mutated.
        self._max_epoch_entries = max(
            1, int(max_epoch_entries or DEFAULT_MAX_EPOCH_ENTRIES)
        )
        self._server_epochs: "OrderedDict[int, int]" = OrderedDict()
        self._user_epochs: "OrderedDict[Tuple[int, Optional[int]], int]" = OrderedDict()
        # Monotonic high-water mark for every epoch ever handed out. A scope
        # with no resident epoch is bound to this value, which is >= every
        # epoch previously assigned, so eviction can never revive a stale
        # decision. It is a single int, not a growing registry.
        self._epoch_seq = 0
        self._epoch_evictions = 0
        self._hits = 0
        self._misses = 0
        self._puts = 0
        self._lock = threading.RLock()

    # -- versioning ---------------------------------------------------------
    def _shared_read(self, sid: int, uid: Optional[int]) -> Tuple[int, int]:
        try:
            value = self._shared.read(sid, uid)
            if isinstance(value, tuple) and len(value) == 2:
                return (int(value[0]), int(value[1]))
        except Exception:
            pass
        return (0, 0)

    def _shared_bump(self, sid: int, uid: Optional[int]) -> Tuple[int, int]:
        try:
            value = self._shared.bump(sid, uid)
            if isinstance(value, tuple) and len(value) == 2:
                return (int(value[0]), int(value[1]))
        except Exception:
            pass
        return (0, 0)

    def _remember_shared(
        self, scope: Tuple[int, Optional[int]], s: int, u: int
    ) -> None:
        # Caller holds ``self._lock``.
        self._shared_seen[scope] = (s, u)
        self._shared_seen.move_to_end(scope)
        while len(self._shared_seen) > self._max_epoch_entries:
            self._shared_seen.popitem(last=False)
        # Per-server high-water across all user scopes. A bump of any scope
        # (server-wide or one member) must be able to advance past the largest
        # version already served for that server, so a later server-wide bump
        # cannot be clamped back to a user's older high-water key.
        prev = self._server_high_water.get(scope[0], (0, 0))
        if s > prev[0] or u > prev[1]:
            self._server_high_water[scope[0]] = (max(s, prev[0]), max(u, prev[1]))
            self._server_high_water.move_to_end(scope[0])
            while len(self._server_high_water) > self._max_epoch_entries:
                self._server_high_water.popitem(last=False)

    def version(self, server_id: int, user_id: int) -> Tuple[int, int]:
        """Current ``(server_epoch, user_epoch)`` for this scope.

        The version folds the process-local epoch together with the SHARED
        cross-node epoch for the scope. Either side advancing changes the key,
        so a decision memoized on one worker becomes unreachable the moment a
        role/membership/override mutation is committed on another worker. A
        missing/unreachable shared store contributes ``0`` and degrades to the
        previous local-only behaviour -- fail closed, never a widened grant.
        """
        sid, uid = int(server_id), int(user_id)
        scope = (sid, uid)
        shared_s, shared_u = self._shared_read(sid, uid)
        with self._lock:
            # A scope with no resident epoch binds to the local high-water
            # mark; the shared counters are independent of that LRU.
            local_s = self._server_epochs.get(sid, self._epoch_seq)
            local_u = self._user_epochs.get(scope, self._epoch_seq)
            prev = self._shared_seen.get(scope, (0, 0))
            s = max(local_s + shared_s, prev[0])
            u = max(local_u + shared_u, prev[1])
            self._remember_shared(scope, s, u)
            return (s, u)

    def bump(self, server_id: int, user_id: Optional[int] = None) -> None:
        """Invalidate decisions by advancing the relevant epoch.

        Call from every role / membership / override / ownership mutation.
        Old-version entries become unreachable immediately; they are pruned
        lazily by TTL/LRU, so this stays O(1) on the hot mutation path. The
        per-scope epoch registries are hard-capped LRUs: one entry per live
        scope, not one per scope ever mutated. A decision computed before this
        bump but filed afterwards carries the pre-bump version (captured by the
        caller and passed to ``put``), so it lands under a key this bump has
        already retired and cannot resurrect a revoked grant.
        """
        sid = int(server_id)
        with self._lock:
            # A server-wide bump retires EVERY user's decisions, including
            # users whose own scope previously saw a larger clamped version
            # (after a per-user bump). Advance the process high-water past the
            # per-server maximum first; incrementing by one alone could leave
            # that user's version unchanged and its cached rows/decisions warm
            # after the revocation.
            hw = self._server_high_water.get(sid, (0, 0))
            self._epoch_seq = max(self._epoch_seq, hw[0], hw[1])
            # Draw a FRESH process-wide epoch. Incrementing before any LRU
            # eviction guarantees the high-water mark seen by evicted scopes is
            # strictly greater than the epoch that was just dropped.
            self._epoch_seq += 1
            epoch = self._epoch_seq
            self._server_epochs[sid] = epoch
            self._server_epochs.move_to_end(sid)
            while len(self._server_epochs) > self._max_epoch_entries:
                self._server_epochs.popitem(last=False)
                self._epoch_evictions += 1
            if user_id is not None:
                key = (sid, int(user_id))
                self._user_epochs[key] = epoch
                self._user_epochs.move_to_end(key)
                while len(self._user_epochs) > self._max_epoch_entries:
                    self._user_epochs.popitem(last=False)
                    self._epoch_evictions += 1

        # Advance the SHARED epoch so sibling workers retire the same decision
        # keys. The local epoch above already moved first, so an unavailable
        # shared backend degrades to the old local-only invalidation.
        uid = None if user_id is None else int(user_id)
        shared_s, shared_u = self._shared_bump(sid, uid)
        with self._lock:
            scope: Tuple[int, Optional[int]] = (sid, uid)
            prev = self._shared_seen.get(scope, (0, 0))
            local_s = self._server_epochs.get(sid, self._epoch_seq)
            local_u = self._user_epochs.get(scope, self._epoch_seq)
            # Force a strictly new combined version even when the shared
            # counter lags a high local high-water (e.g. after an outage).
            self._remember_shared(
                scope,
                max(prev[0], local_s + shared_s) + 1,
                max(prev[1], local_u + shared_u) + 1,
            )

        # Every RBAC mutation funnels through here, so this is the one place
        # that can also evict response caches whose body was computed behind
        # an authorization gate but carries no RBAC version of its own. The
        # per-channel GET response (``channel_api``) is the notable gap: its
        # cached loader ran get_channel (membership + channels.view), and the
        # decorator replayed the warm 200 without re-checking that gate. No
        # role/member/override mutation cleared that namespace, so a viewer
        # who lost access kept a valid channel response for the full TTL.
        try:
            from src.core.database import invalidate_pattern

            invalidate_pattern("channel_api:*")
            # The per-viewer channel list (``server_channels`` at the manager
            # tier and ``server_channels_api`` at the HTTP tier) is the same
            # class of gap: its cached body is the set of channels that passed
            # the ``channels.view`` gate for that viewer. Role/membership/
            # ownership mutations clear those namespaces through their own
            # helpers, but a channel-override revoke only bumped the epoch,
            # leaving a warm list that kept granting a now-revoked view for
            # the whole 30s TTL. Evict them here so every RBAC mutation
            # retires the bundled verdicts.
            invalidate_pattern("server_channels:*")
            invalidate_pattern("server_channels_api:*")
        except Exception:  # pragma: no cover - accelerator cache only
            pass

    # -- decision cache -----------------------------------------------------
    def get(
        self,
        server_id: int,
        user_id: int,
        channel_id: int,
        permission: str,
    ) -> Optional[bool]:
        """Return the cached decision for the *current* role-version, or ``None``.

        The version is derived internally from ``(server_id, user_id)`` on every
        call rather than supplied by the caller. A stale version can therefore
        never be presented to reuse an old grant: after a bump the key simply
        changes to the new epoch and the old entry is unreachable. ``False`` is
        a legitimate decision returned as-is; only ``None`` signals a miss so
        the caller recomputes from the authoritative source.
        """
        version = self.version(server_id, user_id)
        key = (int(server_id), int(user_id), int(channel_id), str(permission), version)
        now = self._clock()
        with self._lock:
            value = self._entries.get(key, _MISSING)
            if value is _MISSING:
                self._misses += 1
                return None
            expiry = self._expires.get(key, 0.0)
            if expiry <= now:
                self._entries.pop(key, None)
                self._expires.pop(key, None)
                self._misses += 1
                return None
            self._hits += 1
            self._entries.move_to_end(key)
            return value  # type: ignore[return-value]

    def put(
        self,
        server_id: int,
        user_id: int,
        channel_id: int,
        permission: str,
        decision: bool,
        version: Optional[Tuple[int, int]] = None,
    ) -> None:
        """Store an authoritative boolean decision under a decision version.

        ``version`` must be the one captured when the authoritative resolution
        began (see ``RolePermissionMixin.has_permission``). When supplied, the
        entry is filed under THAT version instead of a freshly derived one, so
        a role-override rewrite, role change or kick that commits while the
        decision is being computed bumps the epoch and leaves this entry
        permanently unreachable. Re-deriving the version here would instead
        file a PRE-revocation ALLOW under the NEW epoch, where it would be
        replayed for the full decision TTL -- a stale grant that survives the
        mutation even though the mutation invalidated the namespace. Omitting
        ``version`` keeps the legacy behaviour for isolated cache callers.
        """
        if version is None:
            version = self.version(server_id, user_id)
        else:
            version = (int(version[0]), int(version[1]))
        key = (int(server_id), int(user_id), int(channel_id), str(permission), version)
        stored = bool(decision)
        expiry = self._clock() + self._ttl
        with self._lock:
            self._entries[key] = stored
            self._expires[key] = expiry
            heapq.heappush(self._expiry_heap, (expiry, self._seq, key))
            self._seq += 1
            self._entries.move_to_end(key)
            self._prune_locked()
            self._puts += 1

    def _prune_locked(self) -> None:
        now = self._clock()
        # The heap is ordered by deadline, so this loop runs once per entry
        # that actually expired since the last write rather than once for
        # every live entry. A stale tuple (from a re-put or an LRU eviction of
        # the same key) is ignored when its deadline no longer matches the
        # live entry's, so it can never evict a fresh decision. Expiry checks
        # in ``get`` remain the authoritative fail-closed guard: an entry
        # whose heap tuple has not been popped yet is still treated as a miss
        # the moment its deadline passes.
        heap = self._expiry_heap
        while heap and heap[0][0] <= now:
            expiry, _seq, key = heapq.heappop(heap)
            if self._expires.get(key) == expiry:
                self._entries.pop(key, None)
                self._expires.pop(key, None)
        # Hard size ceiling; amortized O(1) per write.
        while len(self._entries) > self._max_entries:
            evicted, _ = self._entries.popitem(last=False)
            self._expires.pop(evicted, None)

    def clear(self) -> None:
        """Drop every decision and reset counters (test isolation / flush).

        Epochs are kept: a clear is a cache flush, not an RBAC change, so
        decisions keyed to the current permissions remain valid if recomputed.
        """
        with self._lock:
            self._entries.clear()
            self._expires.clear()
            self._expiry_heap.clear()
            self._hits = 0
            self._misses = 0
            self._puts = 0

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def stats(self) -> Dict[str, int]:
        """Hit/miss/put counters and current size, for tests/observability."""
        with self._lock:
            return {
                "size": len(self._entries),
                "max_entries": self._max_entries,
                "hits": self._hits,
                "misses": self._misses,
                "puts": self._puts,
                "server_epoch_entries": len(self._server_epochs),
                "user_epoch_entries": len(self._user_epochs),
                "max_epoch_entries": self._max_epoch_entries,
                "epoch_evictions": self._epoch_evictions,
                "epoch_high_water": self._epoch_seq,
                "shared_scope_entries": len(self._shared_seen),
            }


# One process-wide memo. It is keyed only by request-derived values and by a
# monotonically increasing RBAC epoch, never by a credential, so sharing it
# across requests/managers cannot leak one viewer's decision to another.
_channel_access_cache = ChannelAccessCache()


def get_channel_access_cache() -> ChannelAccessCache:
    return _channel_access_cache
