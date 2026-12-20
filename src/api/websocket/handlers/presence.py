"""
Presence handlers - Handle presence-related opcodes (presence_update, typing).
"""

from typing import Optional, Dict, Any, Tuple, List, TYPE_CHECKING
from collections import OrderedDict
import asyncio
import heapq
import threading
import time

import utils.logger as logger
from starlette.concurrency import run_in_threadpool

from src.api.websocket.boundaries import parse_snowflake, validate_presence_payload
from src.api.websocket.connection import Connection
from src.api.websocket.opcodes import GatewayCloseCode
from src.core.presence.typing_audience import TypingAudienceCache
from src.core.presence.validation import resolve_custom_status_expiry
from src.core.security.hardening import HardeningViolation

if TYPE_CHECKING:
    from src.core.presence.manager import PresenceManager

# F12 (hardened): a channel's typing audience is a per-channel property, not a
# per-sender one, so a typing burst in a large server used to re-run a
# per-member permission sweep for every frame. The resolved *viewer set* is
# cached per (server_id, channel_id) for a short TTL, turning subsequent events
# into a dict lookup. The cached value is sender-agnostic — it holds every user
# who may view the channel, and the current sender is removed at read time — so
# one resolution is safely shared by every sender without cross-user leakage.
# The cache is a bounded, epoch-expiring LRU (see TypingAudienceCache), so a
# flood of distinct channels cannot grow it without limit and a membership or
# permission change propagates within one TTL window.
_TYPING_AUDIENCE_TTL_S = 10.0
_MAX_TYPING_AUDIENCE_ENTRIES = 4096
_typing_audience_cache = TypingAudienceCache(
    max_entries=_MAX_TYPING_AUDIENCE_ENTRIES,
    ttl_seconds=_TYPING_AUDIENCE_TTL_S,
)


# A DM conversation's participant list used to be reloaded (a SELECT * over
# every msg_participants row plus full model hydration) on EVERY typing frame.
# Like the server-channel audience above it is a per-conversation property, so
# memoize the user-id projection for a short bounded window. The caller's id is
# part of the key because ``get_participants`` is actor-gated: a user who is not
# a participant must never inherit another caller's audience. The messaging
# object itself is held in the key (not just id()) so its identity cannot be
# recycled while the entry is warm. The two-way block filter still runs on
# every read, so a warm list never widens visibility.
_TYPING_DM_PARTICIPANTS_TTL_S = 10.0
_MAX_TYPING_DM_PARTICIPANTS = 4096
_DM_PARTICIPANT_EXPIRY_HEAP_FACTOR = 2
_DM_PARTICIPANT_HEAP_POP_FALLBACK = 64


class _TypingDmParticipantsCache:
    """Bounded LRU of DM participant-id projections with per-entry expiry.

    ``RecipientResolutionCache`` keys every entry by a shared wall-clock epoch
    bucket. A keystroke burst is not aligned to that bucket: when it straddles
    a boundary the first frame after it misses and reloads every participant
    row -- the exact duplicate read this memo exists to remove. Here the window
    starts when the entry is stored, so one burst pays one load wherever it
    falls on the clock. Explicit invalidation
    (``clear_typing_dm_participant_cache``) still drops entries immediately on
    participant / block / membership writes; the TTL is the cross-worker
    backstop, so it matches the typing-audience window.
    """

    __slots__ = (
        "_max_entries",
        "_ttl",
        "_clock",
        "_entries",
        "_hits",
        "_misses",
        "_lock",
        "_earliest_expiry",
        "_expiries",
        "_generation",
    )

    def __init__(
        self,
        max_entries: int = _MAX_TYPING_DM_PARTICIPANTS,
        ttl_seconds: float = _TYPING_DM_PARTICIPANTS_TTL_S,
        clock=None,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._ttl = float(ttl_seconds)
        if self._ttl <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._clock = clock or time.monotonic
        # key -> (stored_at, generation, participant ids). ``generation``
        # tags the entry's current heap item so stale items left behind by
        # an overwrite, get-expiry deletion or LRU eviction are skipped.
        self._entries: "OrderedDict[tuple, Tuple[float, int, List[int]]]" = (
            OrderedDict()
        )
        self._hits = 0
        self._misses = 0
        self._lock = threading.Lock()
        # Earliest expiry (stored_at + ttl) among retained entries, or inf
        # when empty: the deadline at the head of the ``_expiries`` min-heap
        # once stale heads are discarded. Unlike the epoch caches,
        # front-popping the LRU would be inexact here because a ``get``
        # moves an entry behind fresher ones without extending its
        # per-entry window, so expiry order is tracked by deadline instead
        # (the same min-heap the typing/heartbeat write coalescers use).
        # ``put`` then only ever pops expired heap heads -- work
        # proportional to the entries actually expiring -- instead of
        # walking every retained entry whenever the earliest horizon has
        # passed, which in a low-rate steady state (retained span wider
        # than the TTL) recurs on nearly every put.
        self._earliest_expiry = float("inf")
        # Min-heap of (deadline, generation, key). Generation is unique per
        # put, so heap ordering never compares keys (they hold the messaging
        # object, which is not orderable).
        self._expiries: "List[Tuple[float, int, tuple]]" = []
        self._generation = 0

    def _expired(self, stored_at: float, now: float) -> bool:
        return (now - stored_at) >= self._ttl

    def get(self, parts: tuple) -> Optional[List[int]]:
        """Return a copy of the cached ids for ``parts``, or ``None``."""
        now = self._clock()
        with self._lock:
            entry = self._entries.get(parts)
            if entry is None:
                self._misses += 1
                return None
            stored_at, _generation, value = entry
            if self._expired(stored_at, now):
                del self._entries[parts]
                self._misses += 1
                return None
            if not isinstance(value, (list, tuple)) or any(
                type(item) is not int for item in value
            ):
                # A corrupt/coerced payload must not be replayed:
                # downstream typing fan-out ``int()``-coerces recipients,
                # so ``[True]`` / ``["042"]`` / ``[42.9]`` would become an
                # audience verdict for users 1/42 the authoritative
                # participant rows never attested. ``type(x) is int``
                # rejects bool along with float/str/dict elements. Drop
                # the entry and count a miss so the caller reloads (and
                # reprimes) from ``get_participants``. Mirrors
                # ``RecipientResolutionCache.get``.
                del self._entries[parts]
                self._misses += 1
                return None
            self._hits += 1
            self._entries.move_to_end(parts)
            return list(value)

    def put(self, parts: tuple, recipients: List[int]) -> None:
        """Store ``recipients`` under ``parts`` for one TTL from now."""
        now = self._clock()
        stored = list(recipients)
        with self._lock:
            self._prune_expired_locked(now)
            self._generation += 1
            generation = self._generation
            self._entries[parts] = (now, generation, stored)
            self._entries.move_to_end(parts)
            heapq.heappush(self._expiries, (now + self._ttl, generation, parts))
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            self._refresh_earliest_locked()
            self._compact_expiries_locked()

    def _prune_expired_locked(self, now: float) -> None:
        """Drop only entries whose deadline has passed.

        Pops heap heads while their deadline is at most ``now``; items
        whose generation no longer matches the live entry (overwritten,
        get-expired or LRU-evicted) are skipped lazily. Cost is
        proportional to the entries actually expiring, not to the whole
        retained LRU -- the horizon-gated whole-LRU walk this replaces
        (two passes: delete expired, then recompute the earliest expiry)
        recurred on nearly every put in a low-rate steady state whose
        retained span exceeds the TTL, because each recomputed earliest
        survivor expires within the next put interval. If more than
        ``_DM_PARTICIPANT_HEAP_POP_FALLBACK`` heap items prove expired,
        the prune finishes with one fused linear pass instead of
        O(log n) pops per entry.
        """
        expiries = self._expiries
        entries = self._entries
        pops = 0
        while expiries and expiries[0][0] <= now:
            deadline, generation, key = heapq.heappop(expiries)
            pops += 1
            if pops > _DM_PARTICIPANT_HEAP_POP_FALLBACK:
                # Mass expiry (e.g. a full cache idle past its TTL): heap
                # pops cost O(log n) each, so finish with one fused linear
                # pass -- collect expired keys and survivor heap items
                # together -- instead of popping every expired item. The
                # scan deletes exactly the ``_expired`` set, as before.
                doomed = []
                survivors = []
                for live_key, (stored_at, live_gen, _value) in entries.items():
                    if self._expired(stored_at, now):
                        doomed.append(live_key)
                    else:
                        survivors.append((stored_at + self._ttl, live_gen, live_key))
                for live_key in doomed:
                    del entries[live_key]
                heapq.heapify(survivors)
                self._expiries = survivors
                return
            entry = entries.get(key)
            if entry is None or entry[1] != generation:
                continue
            if not self._expired(entry[0], now):
                # Deadline arithmetic and the subtraction expiry check can
                # disagree by a float ulp at the boundary; keep the entry
                # (its next ``get`` still expires it lazily) and stop.
                heapq.heappush(expiries, (deadline, generation, key))
                break
            del entries[key]

    def _refresh_earliest_locked(self) -> None:
        """Set ``_earliest_expiry`` to the earliest live deadline (or inf).

        Discards stale heap heads (overwritten, get-expired or evicted
        entries) so the head is always a live entry's deadline. Caller
        holds ``_lock``.
        """
        expiries = self._expiries
        entries = self._entries
        while expiries:
            _deadline, generation, key = expiries[0]
            entry = entries.get(key)
            if entry is not None and entry[1] == generation:
                break
            heapq.heappop(expiries)
        self._earliest_expiry = expiries[0][0] if expiries else float("inf")

    def _compact_expiries_locked(self) -> None:
        """Rebuild the heap from live entries when stale items accumulate."""
        if (
            len(self._expiries)
            <= _DM_PARTICIPANT_EXPIRY_HEAP_FACTOR * self._max_entries
        ):
            return
        self._expiries = [
            (stored_at + self._ttl, generation, key)
            for key, (stored_at, generation, _value) in self._entries.items()
        ]
        heapq.heapify(self._expiries)

    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "size": len(self._entries),
                "max_entries": self._max_entries,
                "hits": self._hits,
                "misses": self._misses,
            }

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._expiries.clear()
            self._hits = 0
            self._misses = 0
            self._earliest_expiry = float("inf")


_typing_dm_participants_cache = _TypingDmParticipantsCache()


def clear_typing_dm_participant_cache() -> None:
    """Drop memoized DM participant lists after an audience-changing write."""
    _typing_dm_participants_cache.clear()


def invalidate_typing_audience_cache(
    server_id: Optional[int] = None, channel_id: Optional[int] = None
) -> int:
    """Drop warm typing audiences after a presence/membership change.

    Called on presence transitions (e.g. disconnect) so a stale viewer set
    cannot survive a write. Narrows to matching scopes when ids are supplied;
    with no arguments clears the whole process-local cache. Returns the number
    of entries removed.
    """
    # A membership / presence transition can change a DM participant set too.
    _typing_dm_participants_cache.clear()
    return _typing_audience_cache.invalidate(server_id, channel_id)


# TYPING_START is emitted on every keystroke pause. Building its payload needs
# only the sender's ``username``, but the old path called ``auth.get_user`` for
# every frame: a threadpool round-trip plus a full ``User`` rebuild (encrypted
# field decryption + permission parsing) to read one string. The name is stable
# for minutes, so memoize it per user for a short window. Like the audience
# cache this is a bounded, epoch-expiring LRU: a flood of distinct senders
# cannot grow it without limit, and a rename propagates within one TTL.
_TYPING_USERNAME_TTL_S = 10.0
_MAX_TYPING_USERNAMES = 4096
_USERNAME_MISSING = object()


class _TypingUsernameCache:
    """Bounded, short-TTL LRU of ``user_id -> username`` for typing frames."""

    __slots__ = (
        "_max_entries",
        "_ttl",
        "_clock",
        "_entries",
        "_hits",
        "_misses",
        "_lock",
    )

    def __init__(
        self,
        max_entries: int = _MAX_TYPING_USERNAMES,
        ttl_seconds: float = _TYPING_USERNAME_TTL_S,
        clock=None,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._ttl = float(ttl_seconds)
        if self._ttl <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._clock = clock or time.monotonic
        self._entries: "OrderedDict[tuple, str]" = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._lock = threading.Lock()

    def _key(self, user_id: int) -> tuple:
        return (int(self._clock() / self._ttl), int(user_id))

    def get(self, user_id: int) -> Any:
        """Return the cached username (or ``_USERNAME_MISSING`` on a miss)."""
        key = self._key(user_id)
        with self._lock:
            value = self._entries.get(key, _USERNAME_MISSING)
            if value is not _USERNAME_MISSING:
                self._hits += 1
                self._entries.move_to_end(key)
            else:
                self._misses += 1
            return value

    def put(self, user_id: int, username: str) -> None:
        key = self._key(user_id)
        with self._lock:
            # Exact expiry without a whole-LRU scan: stale entries always
            # form a prefix of the LRU. ``put`` is the only inserter and it
            # prunes before inserting, so after every put all retained
            # entries share that put's epoch, and ``get`` only moves
            # current-epoch keys (its key carries the current epoch).
            # Popping from the front until the current epoch therefore
            # removes exactly the stale set the old scan removed, at O(1)
            # when nothing is stale -- the common same-epoch put -- instead
            # of walking every entry under the lock on every put.
            entries = self._entries
            while entries:
                front = next(iter(entries))
                if front[0] == key[0]:
                    break
                del entries[front]
            self._entries[key] = username
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._hits = 0
            self._misses = 0

    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "size": len(self._entries),
                "max_entries": self._max_entries,
                "hits": self._hits,
                "misses": self._misses,
            }


_typing_username_cache = _TypingUsernameCache()


def get_typing_username_cache_stats() -> Dict[str, int]:
    """Expose username-memo hit/miss counters for observability and tests."""
    return _typing_username_cache.stats()


# A PRESENCE_UPDATE frame used to call ``presence.set_status`` unconditionally.
# set_status rewrites the status/last_seen row, rehydrates the full presence row
# (with its custom-status and activity joins) and refreshes the cache -- even
# when a client merely re-asserts the status it already published (reconnect or
# periodic sync). Collapse identical frames inside a short, bounded per-user
# window. The memo is keyed by user id only (never a token/permission decision),
# is LRU-bounded so a flood of user ids cannot grow it, and stores the persisted
# status so any change forces the next frame through the real write path. It is
# process-local, like the heartbeat/typing coalescers: a cross-worker status
# change is observable on the next write or after this brief window.
_PRESENCE_STATUS_TTL_S = 1.0
_MAX_PRESENCE_STATUS_ENTRIES = 4096


class _PresenceStatusMemo:
    """Bounded, short-window memo of the last status persisted for a user."""

    __slots__ = (
        "_max_entries",
        "_ttl",
        "_clock",
        "_entries",
        "_hits",
        "_misses",
        "_lock",
    )

    def __init__(
        self,
        max_entries: int = _MAX_PRESENCE_STATUS_ENTRIES,
        ttl_seconds: float = _PRESENCE_STATUS_TTL_S,
        clock=None,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._ttl = float(ttl_seconds)
        if self._ttl <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._clock = clock or time.monotonic
        # user_id -> (monotonic time of the persisted write, status string)
        self._entries: "OrderedDict[int, Tuple[float, str]]" = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._lock = threading.Lock()

    def matches(self, user_id: int, status: str) -> bool:
        """True when ``user_id`` already persisted ``status`` in this window."""
        uid = int(user_id)
        now = self._clock()
        with self._lock:
            entry = self._entries.get(uid)
            if entry is not None:
                if (now - entry[0]) >= self._ttl:
                    del self._entries[uid]
                elif entry[1] == str(status):
                    self._hits += 1
                    self._entries.move_to_end(uid)
                    return True
            self._misses += 1
            return False

    def put(self, user_id: int, status: str) -> None:
        """Record a completed status write for ``user_id``."""
        uid = int(user_id)
        now = self._clock()
        with self._lock:
            self._entries[uid] = (now, str(status))
            self._entries.move_to_end(uid)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._hits = 0
            self._misses = 0

    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "size": len(self._entries),
                "max_entries": self._max_entries,
                "hits": self._hits,
                "misses": self._misses,
            }


class _PresenceBroadcastMemo:
    """Bounded memo of the last PRESENCE_UPDATE payload broadcast per user.

    The status memo above collapses the DB write for a re-asserted status,
    but every frame still paid the full fan-out: audience resolution
    (``_get_presence_targets``), the LIVE re-authorization lookups
    (``get_friend_ids`` + ``get_all_shared_member_ids``), the cross-node
    publish and the per-recipient dispatch -- even when the broadcast
    payload was byte-identical to the one sent moments earlier. A client
    re-asserting its presence on reconnect or a periodic sync therefore
    cost one full broadcast per frame.

    ``claim`` is leading-edge: the first frame for a payload broadcasts
    immediately (and records the claim); an identical payload re-claimed
    inside the window is suppressed. Any payload change (status, custom
    text/emoji/expiry) misses and broadcasts immediately, so real
    transitions are never delayed. The window matches the status-write
    memo (1s): after it expires the next identical frame broadcasts again,
    so a recipient who reconnected in between still converges on the next
    re-assert. LRU-bounded like the other memos in this module.
    """

    __slots__ = (
        "_max_entries",
        "_ttl",
        "_clock",
        "_entries",
        "_hits",
        "_misses",
        "_lock",
    )

    def __init__(
        self,
        max_entries: int = _MAX_PRESENCE_STATUS_ENTRIES,
        ttl_seconds: float = _PRESENCE_STATUS_TTL_S,
        clock=None,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._ttl = float(ttl_seconds)
        if self._ttl <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._clock = clock or time.monotonic
        # user_id -> (monotonic time of the broadcast claim, payload fingerprint)
        self._entries: "OrderedDict[int, Tuple[float, tuple]]" = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._lock = threading.Lock()

    def claim(self, user_id: int, fingerprint: tuple) -> bool:
        """Return True when this payload should be broadcast now.

        Records the claim when returning True so an identical payload
        claimed again inside the window returns False. An unparseable user
        id never suppresses a broadcast.
        """
        try:
            uid = int(user_id)
        except (TypeError, ValueError, OverflowError):
            return True
        now = self._clock()
        with self._lock:
            entry = self._entries.get(uid)
            if entry is not None:
                if (now - entry[0]) >= self._ttl:
                    del self._entries[uid]
                elif entry[1] == fingerprint:
                    self._hits += 1
                    self._entries.move_to_end(uid)
                    return False
            self._misses += 1
            self._entries[uid] = (now, fingerprint)
            self._entries.move_to_end(uid)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            return True

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._hits = 0
            self._misses = 0

    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "size": len(self._entries),
                "max_entries": self._max_entries,
                "hits": self._hits,
                "misses": self._misses,
            }


# The typing *write* coalescer collapses redundant DB writes, but every
# gateway TYPING_START frame still paid the full fan-out: the audience
# threadpool hop (including the per-frame two-way block lookup on a warm
# audience), the presence ``start_typing`` hop (Valkey SADD/EXPIRE on every
# frame) and the cross-node dispatch -- even for identical repeats inside
# one second (multi-tab same user, REST+WS dual fire, retries). The window
# matches ``TypingWriteCoalescer`` (1s): ordinary client cadence (the
# first-party client throttles resends to 3s, inside the 6s server typing
# lease and the 7s recipient UI expiry) is never suppressed; only genuine
# sub-second bursts collapse. Process-local and leading-edge like the
# presence broadcast memo above: the first frame dispatches immediately
# through the unchanged live-authorized path, and TYPING_STOP forgets the
# claim so a stop->start always redispatches at once.
_TYPING_DISPATCH_COALESCE_TTL_S = 1.0
_MAX_TYPING_DISPATCH_ENTRIES = 4096


class _TypingDispatchCoalescer:
    """Bounded leading-edge coalescer for typing gateway fan-out.

    One instance coalesces TYPING_START bursts and a second, identical
    one coalesces TYPING_STOP bursts. ``claim(user_id, channel_id)``
    returns True for the first frame of a burst (the caller runs the
    full audience/start-or-stop/dispatch path) and False for identical
    repeats inside the window (recipients already hold the typing
    indicator state from the dispatched frame). An unparseable id never
    suppresses a frame. LRU-bounded like the other memos here.
    """

    __slots__ = (
        "_max_entries",
        "_ttl",
        "_clock",
        "_entries",
        "_hits",
        "_misses",
        "_lock",
    )

    def __init__(
        self,
        max_entries: int = _MAX_TYPING_DISPATCH_ENTRIES,
        ttl_seconds: float = _TYPING_DISPATCH_COALESCE_TTL_S,
        clock=None,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._ttl = float(ttl_seconds)
        if self._ttl <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._clock = clock or time.monotonic
        # (user_id, channel_id) -> monotonic time of the dispatch claim
        self._entries: "OrderedDict[Tuple[int, int], float]" = OrderedDict()
        self._hits = 0
        self._misses = 0
        self._lock = threading.Lock()

    def _key(self, user_id, channel_id) -> Optional[Tuple[int, int]]:
        try:
            return (int(user_id), int(channel_id))
        except (TypeError, ValueError, OverflowError):
            return None

    def claim(self, user_id: int, channel_id: int) -> bool:
        """Return True when this frame should run the full typing path."""
        key = self._key(user_id, channel_id)
        if key is None:
            return True
        now = self._clock()
        with self._lock:
            claimed_at = self._entries.get(key)
            if claimed_at is not None:
                if (now - claimed_at) >= self._ttl:
                    del self._entries[key]
                else:
                    self._hits += 1
                    self._entries.move_to_end(key)
                    return False
            self._misses += 1
            self._entries[key] = now
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            return True

    def forget(self, user_id: int, channel_id: int) -> int:
        """Drop one claim (TYPING_STOP); return the number removed."""
        key = self._key(user_id, channel_id)
        if key is None:
            return 0
        with self._lock:
            return 1 if self._entries.pop(key, None) is not None else 0

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._hits = 0
            self._misses = 0

    def stats(self) -> Dict[str, int]:
        with self._lock:
            return {
                "size": len(self._entries),
                "max_entries": self._max_entries,
                "hits": self._hits,
                "misses": self._misses,
            }


def _exclude_blocked_recipients(actor_id: int, recipients: List[int]) -> List[int]:
    """Drop recipients who have a block relationship with ``actor_id``.

    Typing frames are published with an *explicit* recipient list, so the
    gateway router's DM block filter (which only applies to implicit routing)
    never sees them. Server-channel viewers are resolved from ``channels.view``
    permission alone, and a blocked pair can still share a server -- without
    this gate a blocked user keeps receiving the other's typing frames.
    ``get_all_blocked_ids`` is the authoritative two-way block set. A failed
    lookup fails closed: withhold the whole audience. Applied per actor at read
    time (like sender exclusion) so the shared per-channel cache stays
    sender-agnostic.
    """
    if not recipients:
        return recipients
    import src.api as api

    relationships = api.get_relationships()
    if not relationships:
        return recipients
    # An uninitialized relationships module has no block data at all (the
    # optional module is simply not wired in this deployment). Match the DM
    # helper: leave the audience unchanged so typing still works, rather than
    # treating "no source" as a failed lookup. Once wired, a lookup failure
    # below fails closed.
    if (
        getattr(relationships, "_setup_complete", None) is False
        and getattr(relationships, "_manager", None) is None
    ):
        return recipients
    try:
        blocked_ids = {int(x) for x in relationships.get_all_blocked_ids(actor_id)}
    except Exception as e:
        logger.debug(f"typing audience block lookup failed: {e}")
        return []
    return [uid for uid in recipients if int(uid) not in blocked_ids]


def _get_channel_recipients(
    user_id: int, channel_id: int
) -> Tuple[List[int], Optional[int]]:
    """Resolve the users who should receive typing events for a channel.

    Server channels: the members who can still view the channel. DM
    conversations: the other participants. Returns ``([], None)`` when the
    user has no access to the channel (or it does not exist), which callers
    use both to build the correct audience and to validate the channel.

    Returns:
        Tuple of (recipient_user_ids, server_id_or_None)
    """
    import src.api as api

    user_ids: List[int] = []
    server_id: Optional[int] = None

    servers_mod = api.get_servers()
    if servers_mod:
        channel = None
        try:
            # CORRECTNESS FIX: resolve the channel ONCE for the sender, then
            # filter members with cached permission checks. Previously every
            # member triggered a full get_channel() (channel row lookup +
            # membership query + permission check) per typing event.
            channel = servers_mod.get_channel(channel_id, user_id)
            if channel:
                sid = getattr(channel, "server_id", None)
                if sid:
                    server_id = sid
                    viewers = _typing_audience_cache.get(int(sid), int(channel_id))
                    if viewers is not None:
                        # Warm hit: strip the current sender at read time. The
                        # cached set is shared across senders, so baking one
                        # sender's exclusion into it would leak their audience
                        # into another user's typing event. Apply the two-way
                        # block filter here too, for the same reason.
                        audience = [uid for uid in viewers if int(uid) != int(user_id)]
                        return _exclude_blocked_recipients(user_id, audience), server_id

                    # Cold path: resolve the FULL set of users who may view the
                    # channel. Deliberately do NOT exclude ``user_id`` here —
                    # keeping the value sender-agnostic is what makes one cache
                    # entry safe to reuse for every sender in a burst.
                    member_user_ids = servers_mod.get_member_user_ids(sid)
                    has_perm = getattr(servers_mod, "has_permission", None)
                    allowed: List[int] = []
                    for member_user_id in member_user_ids:
                        try:
                            # SECURITY: get_member_user_ids() is the raw
                            # srv_members.user_id projection with no type
                            # filtering. has_permission() coerces with
                            # int(user_id), so a malformed-but-coercible value
                            # ("05"->5, " 8 "->8, True->1, 5.9->5) can pass the
                            # channels.view gate. Appending it raw then lets
                            # int() at the cache boundary (typing_audience.put)
                            # or in dispatch_event launder it into a principal
                            # that never proved view rights, admitting the wrong
                            # viewer to TYPING_START/STOP fan-out. type() also
                            # rejects bool; genuine integer members preserved.
                            if type(member_user_id) is not int:
                                continue
                            if callable(has_perm):
                                if has_perm(
                                    member_user_id, sid, "channels.view", channel_id
                                ):
                                    allowed.append(member_user_id)
                            elif servers_mod.get_channel(channel_id, member_user_id):
                                allowed.append(member_user_id)
                        except Exception as member_error:
                            logger.debug(
                                f"typing audience member check failed: {member_error}"
                            )
                            continue

                    _typing_audience_cache.put(int(sid), int(channel_id), allowed)
                    user_ids = [uid for uid in allowed if int(uid) != int(user_id)]
        except Exception as audience_error:
            logger.debug(f"typing audience resolution failed: {audience_error}")

        # FAIL CLOSED on an unverifiable channel. ``get_channel`` returns None
        # for a DM, a deleted channel, a failed lookup, AND a real server
        # channel this sender can no longer view. Without a membership-agnostic
        # probe the DM fallback below would resolve the linked server
        # conversation's participants via ``is_participant`` -- which grants
        # every member of the server regardless of ``channels.view`` -- and
        # deliver TYPING_START/STOP into a channel the emitting socket cannot
        # see. The REST typing route applies the same ``channel_exists`` gate;
        # mirror it here so the gateway path cannot be used to bypass it. A
        # raising probe is treated as "channel exists" and withholds delivery.
        if not user_ids and channel is None:
            channel_exists = getattr(servers_mod, "channel_exists", None)
            if callable(channel_exists):
                try:
                    is_server_channel = bool(channel_exists(channel_id))
                except Exception as probe_error:
                    logger.debug(
                        f"typing channel-existence probe failed: {probe_error}"
                    )
                    is_server_channel = True
                if is_server_channel:
                    return [], None

    if not user_ids:
        messaging = api.get_messaging()
        if messaging:
            # DM participants are a per-conversation property. The old path
            # reloaded every participant row -- and rehydrated a Participant
            # model for each -- on every TYPING_START / TYPING_STOP frame.
            # Memoize the id projection across a keystroke burst; the actor is
            # in the key so this stays actor-gated, and the block filter below
            # is still applied at read time.
            audience_key = (int(user_id), int(channel_id), messaging)
            participant_ids = _typing_dm_participants_cache.get(audience_key)
            if participant_ids is None:
                try:
                    participants = messaging.get_participants(user_id, channel_id)
                except Exception as participant_error:
                    logger.debug(
                        f"typing conversation participants failed: {participant_error}"
                    )
                    participants = None
                participant_ids = (
                    [p.user_id for p in participants] if participants else []
                )
                _typing_dm_participants_cache.put(audience_key, participant_ids)
            user_ids = [p for p in participant_ids if p != user_id]

    return _exclude_blocked_recipients(user_id, user_ids), server_id


class PresenceHandler:
    """Handles presence-related opcodes."""

    def __init__(self, presence_module: Optional["PresenceManager"] = None):
        """
        Initialize the presence handler.

        Args:
            presence_module: Presence module for status updates
        """
        self._presence: Optional["PresenceManager"] = presence_module
        self._status_memo = _PresenceStatusMemo()
        self._broadcast_memo = _PresenceBroadcastMemo()
        self._typing_dispatch_coalescer = _TypingDispatchCoalescer()
        self._typing_stop_coalescer = _TypingDispatchCoalescer()

    async def handle_presence_update(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle presence update opcode."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        if not data or not self._presence:
            return None, None, None

        try:
            fields = validate_presence_payload(data)
        except ValueError as exc:
            logger.warning(
                f"User {connection.user_id} sent invalid presence payload: {exc}"
            )
            return None, None, int(GatewayCloseCode.DECODE_ERROR)
        status = fields["status"]
        custom_status = fields["custom_status"]
        custom_emoji = fields["custom_emoji"]
        custom_status_expiry = fields["custom_status_expiry"]
        activities = fields["activities"]

        try:
            custom_status_expires_at = resolve_custom_status_expiry(
                custom_status_expiry
            )
        except HardeningViolation as exc:
            logger.warning(
                f"User {connection.user_id} sent invalid custom status expiry: {exc}"
            )
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        try:
            from src.core.presence import UserStatus

            status_enum = UserStatus(status)
        except ValueError:
            logger.warning(
                f"User {connection.user_id} sent invalid presence status: {status}"
            )
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        activity = None
        if activities:
            try:
                from src.core.presence import ActivityType

                activity_type = ActivityType(activities[0].get("type", "custom"))
                activity = {
                    "activity_type": activity_type,
                    "name": activities[0].get("name", ""),
                    "details": activities[0].get("details"),
                    "state": activities[0].get("state"),
                }
            except (ValueError, KeyError, TypeError):
                logger.warning(
                    f"User {connection.user_id} sent invalid activity data: {activities[0]}"
                )
                return None, None, int(GatewayCloseCode.DECODE_ERROR)

        try:
            assert connection.user_id is not None
            uid = connection.user_id
            # A reconnect/periodic re-assert repeats the same status. Skip the
            # unconditional row rewrite + full presence rehydration for frames
            # inside the memo window; the event below still goes out on every
            # frame, and a changed status always takes the real write path.
            if self._status_memo.matches(uid, status_enum.value):
                status_presence = None
                presence_changed = False
            else:
                status_presence = await run_in_threadpool(
                    self._presence.set_status, uid, status_enum
                )
                self._status_memo.put(uid, status_enum.value)
                presence_changed = True

            if activity:
                activity_name = activity.get("name", "").strip()
                if activity_name:
                    try:
                        await run_in_threadpool(
                            self._presence.set_activity,
                            uid,
                            activity["activity_type"],
                            activity_name,
                            details=activity["details"],
                            state=activity["state"],
                        )
                    except Exception:
                        logger.warning(f"Failed to set activity for user {uid}")

            # Persist + broadcast custom status. (P2 fix)
            #
            # ``custom_status`` is only present when the client is explicitly
            # updating it. When it is omitted (e.g. a reconnect that just
            # re-asserts the connection status) we must NOT wipe the existing
            # persisted custom status, so we leave it untouched and simply
            # reflect it in the broadcast.
            broadcast_status = status if status != "invisible" else "offline"
            broadcast_custom: Optional[str] = None
            broadcast_emoji: Optional[str] = None
            broadcast_expires: Optional[int] = None
            if custom_status is not None or custom_emoji is not None:
                text = (custom_status or "").strip()
                emoji = (custom_emoji or "").strip() if custom_emoji else None
                # CORRECTNESS FIX: an emoji-only status (empty text, non-empty
                # emoji) is a valid persisted status — the core manager
                # explicitly supports it. Only empty-text AND empty-emoji is
                # a clear.
                if text or emoji:
                    await run_in_threadpool(
                        self._presence.set_custom_status,
                        uid,
                        text,
                        emoji,
                        custom_status_expires_at,
                    )
                    presence_changed = True
                    broadcast_custom = text if broadcast_status != "offline" else None
                    broadcast_emoji = emoji if broadcast_status != "offline" else None
                    broadcast_expires = (
                        custom_status_expires_at
                        if broadcast_status != "offline"
                        else None
                    )
                else:
                    await run_in_threadpool(self._presence.clear_custom_status, uid)
                    presence_changed = True
            else:
                try:
                    # set_status returned a freshly rehydrated presence; reuse
                    # it so a presence-update frame does not reload the full
                    # row twice. Coalesced frames have no fresh object, so they
                    # fall back to the cached lookup for the broadcast fields.
                    pres = status_presence
                    if pres is None:
                        pres = await run_in_threadpool(self._presence.get_presence, uid)
                    if pres and pres.custom_status:
                        cs_text = pres.custom_status.text
                        cs_emoji = pres.custom_status.emoji
                        cs_expires = pres.custom_status.expires_at
                        broadcast_custom = (
                            cs_text if broadcast_status != "offline" else None
                        )
                        broadcast_emoji = (
                            cs_emoji if broadcast_status != "offline" else None
                        )
                        broadcast_expires = (
                            cs_expires if broadcast_status != "offline" else None
                        )
                except Exception:
                    logger.debug(f"Failed to read persisted presence for {uid}")

            if presence_changed:
                # The single-user REST presence read memoizes its scrubbed
                # body under ``presence_read_api:*`` for a few seconds, and the
                # REST mutation route drops that namespace on every write.
                # This gateway frame is the normal client path for switching
                # to ``invisible``: without the same invalidation a viewer who
                # polled just before the switch keeps receiving the
                # pre-invisible status and custom status until the TTL lapses
                # -- exactly the state invisible mode must hide.
                try:
                    from src.api.routes.presence import (
                        _invalidate_presence_read_cache,
                    )

                    _invalidate_presence_read_cache()
                except Exception as cache_error:
                    logger.debug(
                        f"Presence read-cache invalidation failed: {cache_error}"
                    )

            await self._dispatch_presence_to_friends(
                uid,
                broadcast_status,
                broadcast_custom,
                broadcast_emoji,
                broadcast_expires,
            )
        except Exception as e:
            logger.warning(f"Presence update failed: {e}")

        return None, None, None

    async def handle_typing_start(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle typing start opcode - user started typing in a channel."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        if not data:
            return None, None, None

        channel_id = data.get("channel_id")
        if not channel_id:
            return None, None, None

        # A bare int() accepted negatives and arbitrarily large ids, which
        # then reached the channel/participant lookups and the fan-out. Bound
        # the id at the gateway boundary like every other snowflake.
        try:
            channel_id = parse_snowflake(channel_id, "channel_id")
        except (ValueError, TypeError):
            return None, None, None

        assert connection.user_id is not None

        # Coalesce sub-second bursts before any fan-out work: recipients
        # already hold this typing indicator from the frame that claimed
        # this (user, channel) moments ago, so a repeat inside the window
        # skips the audience/block resolution, the start_typing hop and
        # the dispatch entirely. The claiming frame always runs the full
        # live-authorized path below.
        if not self._typing_dispatch_coalescer.claim(connection.user_id, channel_id):
            return None, None, None

        # A claiming start re-arms the indicator recipients just had
        # cleared, so it releases any stop claim: the next stop must
        # dispatch immediately even inside the stop window.
        self._typing_stop_coalescer.forget(connection.user_id, channel_id)

        # The channel-audience read and (on a cold username cache) the
        # sender's user read are independent: both are keyed only by ids
        # already authorized at the gateway boundary -- the authenticated
        # connection's user id and the parsed channel id -- they fill disjoint
        # fields (viewer list/server scope vs display name), and neither
        # consults the other's result. Resolve them together so a cold-cache
        # typing frame does not pay two serialized threadpool hops. Each keeps
        # its own fallback: an empty audience still suppresses the event (the
        # channel view gate), and a failed user lookup still falls back to the
        # anonymous "Someone" below.
        audience_task = run_in_threadpool(
            _get_channel_recipients, connection.user_id, channel_id
        )

        # Resolve the sender's username for the typing event. A burst emits one
        # frame per keystroke pause; resolving the name on every frame paid a
        # threadpool hop plus a full ``User`` rebuild just to read one string.
        # Memoize per user for a short bounded window (see
        # ``_typing_username_cache``) so the burst resolves it once.
        username = _typing_username_cache.get(connection.user_id)
        username_task = None
        if username is _USERNAME_MISSING:
            username = None
            import src.api as api

            auth = api.get_auth()
            if auth:

                async def _resolve_username() -> Optional[str]:
                    # Snapshot the id: the connection may be unbound by the
                    # time this coroutine runs.
                    user_id = connection.user_id
                    if user_id is None:
                        return None
                    try:
                        user = await run_in_threadpool(auth.get_user, user_id)
                        if user and user.username:
                            name = user.username
                            _typing_username_cache.put(user_id, name)
                            return name
                    except Exception as user_error:
                        logger.debug(f"typing user lookup failed: {user_error}")
                    return None

                username_task = _resolve_username()

        if username_task is None:
            recipients, server_id = await audience_task
        else:
            (recipients, server_id), username = await asyncio.gather(
                audience_task, username_task
            )

        if not recipients:
            return None, None, None

        # Record typing in presence module
        if self._presence:
            try:
                await run_in_threadpool(
                    self._presence.start_typing, connection.user_id, channel_id
                )
            except Exception as typing_error:
                logger.debug(f"presence start_typing failed: {typing_error}")

        # Dispatch typing event to channel members
        await self._dispatch_typing_event(
            connection.user_id,
            channel_id,
            username,
            is_start=True,
            recipients=recipients,
            server_id=server_id,
        )

        return None, None, None

    async def handle_typing_stop(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle typing stop opcode - user stopped typing in a channel."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        if not data:
            return None, None, None

        channel_id = data.get("channel_id")
        if not channel_id:
            return None, None, None

        # A bare int() accepted negatives and arbitrarily large ids, which
        # then reached the channel/participant lookups and the fan-out. Bound
        # the id at the gateway boundary like every other snowflake.
        try:
            channel_id = parse_snowflake(channel_id, "channel_id")
        except (ValueError, TypeError):
            return None, None, None

        assert connection.user_id is not None

        # Coalesce sub-second stop bursts symmetrically with starts:
        # recipients already hold the cleared indicator from the stop
        # that claimed this (user, channel) moments ago, so a repeat
        # inside the window skips the stop_typing hop (Valkey
        # SREM + DB DELETE), the audience/block resolution and the
        # dispatch entirely. The claiming stop always runs the full
        # path below; a claiming start forgets this claim (above).
        # Claim BEFORE releasing the start claim: a suppressed repeat
        # provably has no start claim to release (the claiming stop
        # already forgot it, and any claiming start since then would
        # have forgotten this stop claim), so repeats skip the forget's
        # lock/key work entirely -- the same claim-first ordering the
        # start path above already uses.
        if not self._typing_stop_coalescer.claim(connection.user_id, channel_id):
            return None, None, None

        # A stop ends the indicator recipients hold, so it releases the
        # dispatch claim: the next start must dispatch immediately even
        # inside the coalescing window.
        self._typing_dispatch_coalescer.forget(connection.user_id, channel_id)

        # Clear typing in presence module
        if self._presence:
            try:
                await run_in_threadpool(
                    self._presence.stop_typing, connection.user_id, channel_id
                )
            except Exception as typing_error:
                logger.debug(f"presence stop_typing failed: {typing_error}")

        # Dispatch typing stop event only to channel members
        recipients, server_id = await run_in_threadpool(
            _get_channel_recipients, connection.user_id, channel_id
        )
        if not recipients:
            return None, None, None

        await self._dispatch_typing_event(
            connection.user_id,
            channel_id,
            None,
            is_start=False,
            recipients=recipients,
            server_id=server_id,
        )

        return None, None, None

    async def _dispatch_presence_to_friends(
        self,
        user_id: int,
        status: str,
        custom_status: Optional[str] = None,
        custom_emoji: Optional[str] = None,
        custom_status_expires_at: Optional[int] = None,
    ) -> None:
        """Dispatch presence update to friends and server members."""
        try:
            # Batch identical re-asserts: when the exact payload already
            # broadcast for this user inside the memo window, recipients
            # already hold this state, so skip the audience resolution,
            # live re-authorization and cross-node publish entirely. The
            # first frame of any payload (and any change) still goes out
            # immediately via the full path below.
            fingerprint = (
                str(status),
                custom_status,
                custom_emoji,
                custom_status_expires_at,
            )
            if not self._broadcast_memo.claim(user_id, fingerprint):
                return

            from src.api.routes.presence import (
                _get_presence_targets,
                _build_presence_event_data,
                _presence_recipients_live_authorized,
            )

            # Cached audience is a snapshot; re-authorize LIVE at delivery.
            target_user_ids = _presence_recipients_live_authorized(
                user_id, _get_presence_targets(user_id)
            )

            if not target_user_ids:
                return

            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
            from src.core.events.models import Event
            from src.core.events.types import EventType

            if ws_is_setup():
                dispatcher = get_dispatcher()
                event = Event(
                    event_type=EventType.PRESENCE_UPDATE,
                    data=_build_presence_event_data(
                        user_id,
                        status,
                        custom_status,
                        custom_emoji,
                        custom_status_expires_at,
                    ),
                )
                # Cross-node fan-out: EventManager.dispatch() is the ONLY path
                # that publishes to the cross-worker Valkey channel. The old
                # direct dispatcher.dispatch_event() call reached just this
                # process's sockets, so a friend connected to a sibling node
                # never saw the presence transition. The gateway dispatcher is
                # registered as a critical subscriber, so routing via the
                # manager still delivers locally exactly once (no duplicate).
                from src.core import events as events_module

                if events_module.is_setup():
                    events_module.dispatch(event, user_ids=list(target_user_ids))
                else:
                    # Standalone/test scaffolding without the events manager
                    # keeps the historical local-only behaviour.
                    await dispatcher.dispatch_event(event, list(target_user_ids))
                logger.debug(
                    f"Dispatched presence update for user {user_id} to {len(target_user_ids)} users"
                )
        except Exception as e:
            logger.debug(f"Failed to dispatch presence: {e}")

    async def _dispatch_typing_event(
        self,
        user_id: int,
        channel_id: int,
        username: Optional[str],
        is_start: bool,
        recipients: Optional[List[int]] = None,
        server_id: Optional[int] = None,
    ) -> None:
        """Dispatch typing start/stop event to channel members."""
        try:
            from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
            from src.core.events.models import Event
            from src.core.events.types import EventType

            if not ws_is_setup():
                return

            dispatcher = get_dispatcher()

            if recipients is None:
                recipients, server_id = await run_in_threadpool(
                    _get_channel_recipients, user_id, channel_id
                )

            if not recipients:
                return

            if is_start:
                event = Event(
                    event_type=EventType.TYPING_START,
                    data={
                        "channel_id": str(channel_id),
                        "user_id": str(user_id),
                        "username": username or "Someone",
                    },
                    server_id=server_id,
                    channel_id=channel_id,
                )
            else:
                event = Event(
                    event_type=EventType.TYPING_STOP,
                    data={
                        "channel_id": str(channel_id),
                        "user_id": str(user_id),
                    },
                    server_id=server_id,
                    channel_id=channel_id,
                )

            # Cross-node fan-out: the local dispatcher reaches only sockets
            # attached to THIS process. Route through EventManager.dispatch()
            # when the shared broker is available so a viewer connected to a
            # sibling worker sees the typing indicator too; the dispatcher is
            # a critical subscriber, so local delivery still happens exactly
            # once (no duplicate). Single-node / standalone scaffolding keeps
            # the historical direct-dispatch path.
            from src.core import events as events_module
            from src.core.database import valkey_available

            if events_module.is_setup() and valkey_available():
                events_module.dispatch(event, user_ids=list(recipients))
            else:
                await dispatcher.dispatch_event(event, recipients)
        except Exception as e:
            logger.debug(f"Failed to dispatch typing event: {e}")
