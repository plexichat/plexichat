"""Bounded, short-TTL cache of per-channel typing audiences.

Why this exists
---------------
The recipients of a typing event in a server channel are a property of the
*channel* (its members who can view it), not of the sender. Resolving that set
is expensive: it lists every server member and runs a ``channels.view``
permission check for each one. A typing burst in a large channel used to repeat
that whole walk for every frame.

This cache memoizes the sender-agnostic viewer set per channel for a short
epoch. The caller removes the current sender from the cached set when building
an audience, so a single resolution is safely shared by every sender in a
typing burst. Storing the *full* viewer set (instead of the set minus one
particular sender) is what makes the entry safe to share: no sender's identity
is baked into the cached value, so one user's audience can never leak into
another's.

The design mirrors :mod:`src.core.events.recipient_cache`:

* **Bounded** — a fixed-size LRU, so retained audience lists cannot grow
  without limit even under a flood of distinct channels.
* **Short-lived and RBAC-versioned** — keys carry both a monotonic time epoch
  and the server's RBAC epoch, so a membership or permission change propagates
  within one TTL window and exact expiry is enforced on write instead of
  relying on lazy reads. Folding the RBAC epoch into the key means a role edit
  that revokes a member's ``channels.view`` retires that member's stale viewer
  set on the very next read, not after the whole TTL.
* **Copy-safe** — :meth:`get` returns a fresh list so a caller mutating its
  audience cannot corrupt a later reuse of the same resolution.
* **Explicit invalidation** — :meth:`invalidate` drops matching channels on a
  presence change so a stale audience never survives a write.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from typing import Dict, Iterable, List, Optional, Set, Tuple

#: 4096 small viewer sets is ample for bursts across many channels while
#: keeping the retained memory tightly bounded. (Matches the previous bound.)
DEFAULT_CACHE_ENTRIES = 4096

#: Ten seconds bounds audience staleness tightly enough for a revoked member to
#: receive at most one stale burst, while collapsing a typing burst into a
#: single resolution. (Matches the previous typing-audience TTL.)
DEFAULT_TTL_SECONDS = 10.0

_MISSING = object()


class TypingAudienceCache:
    """LRU of per-channel viewer sets keyed by scope identity + time epoch."""

    def __init__(
        self,
        max_entries: int = DEFAULT_CACHE_ENTRIES,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        clock=None,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._ttl_seconds = float(ttl_seconds)
        if self._ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._clock = clock or time.monotonic
        # (time_epoch, rbac_epoch, server_id, channel_id) -> viewer set. The
        # RBAC epoch is bumped by every role/membership/override/ownership
        # write, so a revoked channels.view verdict becomes unreachable now.
        self._entries: "OrderedDict[Tuple[int, int, int, int], Tuple[int, ...]]" = (
            OrderedDict()
        )
        # Keys grouped by server / channel scope, kept in step with
        # ``_entries`` on every insert, prune, eviction and removal. Lets
        # scoped ``invalidate`` visit only matching-scope keys instead of
        # scanning the whole bounded LRU under the lock (a warm 4096-entry
        # cache paid ~0.7ms per absent-scope invalidation).
        self._keys_by_server: Dict[int, Set[Tuple[int, int, int, int]]] = {}
        self._keys_by_channel: Dict[int, Set[Tuple[int, int, int, int]]] = {}
        self._hits = 0
        self._misses = 0
        self._lock = threading.Lock()

    def _epoch(self) -> int:
        return int(self._clock() / self._ttl_seconds)

    @staticmethod
    def _rbac_epoch(server_id: int) -> Optional[int]:
        """Current role epoch for ``server_id``, or ``None`` on any failure."""
        try:
            from src.core.servers.channel_access_cache import get_channel_access_cache

            return int(get_channel_access_cache().version(int(server_id), 0)[0])
        except Exception:
            return None

    def get(self, server_id: int, channel_id: int) -> Optional[List[int]]:
        """Return a copy of the cached viewers for a channel, or ``None``.

        The returned set is the full list of users who may view the channel;
        the caller must remove the current sender before dispatching.
        """
        rbac = self._rbac_epoch(server_id)
        if rbac is None:
            with self._lock:
                self._misses += 1
            return None
        key = (self._epoch(), rbac, int(server_id), int(channel_id))
        with self._lock:
            cached = self._entries.get(key, _MISSING)
            if cached is not _MISSING:
                if not isinstance(cached, (list, tuple)) or any(
                    type(uid) is not int for uid in cached
                ):
                    # A corrupt/coerced payload must not be replayed (even
                    # partially): filtering it here would count a hit and
                    # serve a stale partial audience instead of recomputing,
                    # a dict/scalar entry would replay keys or raise, and
                    # downstream fan-out ``int()``-coerces recipients so
                    # ``[True]`` / ``["042"]`` / ``[42.9]`` would become a
                    # viewer verdict for users 1/42 the authoritative
                    # ``channels.view`` sweep never attested. ``type(x) is
                    # int`` rejects bool along with float/str elements. Drop
                    # the entry (and its scope indexes) and count a miss so
                    # the caller reloads and reprimes. Mirrors
                    # ``RecipientResolutionCache.get`` and
                    # ``_TypingDmParticipantsCache.get``.
                    self._remove_entry_locked(key)
                    self._misses += 1
                    return None
                self._hits += 1
                self._entries.move_to_end(key)
                return list(cached)
            self._misses += 1
            return None

    def put(self, server_id: int, channel_id: int, viewers: Iterable[int]) -> None:
        """Store a channel's full viewer set under the current epochs.

        Only genuine integer ids are admitted. ``get_member_user_ids`` is the
        raw ``srv_members.user_id`` projection with no type filtering, and the
        permission resolver coerces ids with ``int()``; a malformed-but-coercible
        value (``"05"``, ``" 8 "``, ``True``, ``5.9``) can pass ``channels.view``
        and reach this boundary. Coercing it here with ``int(uid)`` would launder
        it into a principal that never proved view rights, and because a warm
        ``get`` returns plain ints it would then sail past the fan-out boundary's
        ``type(uid) is int`` filter — admitting the wrong viewer to
        TYPING_START/STOP. Reject non-int values instead (``type()`` also rejects
        bool). Genuine integer members are preserved verbatim.
        """
        rbac = self._rbac_epoch(server_id)
        if rbac is None:
            return
        key = (self._epoch(), rbac, int(server_id), int(channel_id))
        stored = tuple(uid for uid in viewers if type(uid) is int)
        with self._lock:
            self._prune_stale_locked()
            self._entries[key] = stored
            self._entries.move_to_end(key)
            self._index_add_locked(key)
            while len(self._entries) > self._max_entries:
                evicted, _value = self._entries.popitem(last=False)
                self._index_discard_locked(evicted)

    def invalidate(
        self, server_id: Optional[int] = None, channel_id: Optional[int] = None
    ) -> int:
        """Drop matching entries across all epochs; return the count removed.

        With no arguments the whole (process-local) cache is dropped. Supplying
        a server and/or channel id narrows the invalidation to matching scopes.
        """
        with self._lock:
            if server_id is None and channel_id is None:
                removed = len(self._entries)
                self._entries.clear()
                self._keys_by_server.clear()
                self._keys_by_channel.clear()
                return removed
            # Scoped invalidation visits only the indexed keys for the
            # supplied scope -- the same matching set the old whole-LRU
            # scan selected, at O(keys in scope) instead of O(all entries).
            # With both ids supplied the server bucket is filtered by
            # channel; with only a channel id the channel bucket is used.
            if server_id is not None:
                candidates = list(self._keys_by_server.get(int(server_id), ()))
                if channel_id is not None:
                    cid = int(channel_id)
                    candidates = [k for k in candidates if k[3] == cid]
            else:
                candidates = list(
                    self._keys_by_channel.get(int(channel_id), ())  # type: ignore[arg-type]
                )
            removed = 0
            for key in candidates:
                if self._remove_entry_locked(key):
                    removed += 1
            return removed

    def clear(self) -> None:
        """Drop every cached resolution and reset counters (e.g. in tests)."""
        with self._lock:
            self._entries.clear()
            self._keys_by_server.clear()
            self._keys_by_channel.clear()
            self._hits = 0
            self._misses = 0

    def stats(self) -> Dict[str, int]:
        """Hit/miss counters and current size, for observability and tests."""
        with self._lock:
            return {
                "size": len(self._entries),
                "max_entries": self._max_entries,
                "hits": self._hits,
                "misses": self._misses,
            }

    def _index_add_locked(self, key: Tuple[int, int, int, int]) -> None:
        """Record ``key`` in both scope indexes. Caller holds ``_lock``."""
        self._keys_by_server.setdefault(key[2], set()).add(key)
        self._keys_by_channel.setdefault(key[3], set()).add(key)

    def _index_discard_locked(self, key: Tuple[int, int, int, int]) -> None:
        """Drop ``key`` from both scope indexes, pruning empty buckets.

        Empty buckets are removed rather than kept as empty sets: an
        invalidated/finished channel must not leave a permanent per-id entry
        behind in an index that is otherwise bounded by live entries.
        """
        for index, scope in (
            (self._keys_by_server, key[2]),
            (self._keys_by_channel, key[3]),
        ):
            bucket = index.get(scope)
            if bucket is None:
                continue
            bucket.discard(key)
            if not bucket:
                del index[scope]

    def _remove_entry_locked(self, key: Tuple[int, int, int, int]) -> bool:
        """Drop ``key`` from the LRU and its scope indexes; report existence."""
        if self._entries.pop(key, _MISSING) is _MISSING:
            return False
        self._index_discard_locked(key)
        return True

    def _prune_stale_locked(self) -> None:
        """Drop entries from earlier epochs so TTL expiry is exact, not lazy.

        Stale entries always form a prefix of the LRU: ``put`` prunes before
        inserting, so after every put all retained entries share that put's
        epoch, and entries written in a later epoch are only ever appended
        (or moved to the end by a same-epoch ``get``) behind them. Popping
        from the front until the current epoch therefore removes exactly the
        stale set the old whole-LRU scan removed, at O(1) when nothing is
        stale -- the common same-epoch put -- instead of walking all entries
        under the lock on every put.
        """
        current = self._epoch()
        entries = self._entries
        while entries:
            key = next(iter(entries))
            if key[0] == current:
                break
            del entries[key]
            self._index_discard_locked(key)
