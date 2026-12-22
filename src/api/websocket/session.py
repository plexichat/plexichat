"""
Session management - Manages gateway sessions and connections.
"""

from collections import deque
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple, cast
import hashlib
import hmac
import json
import math
import time
import secrets
import threading
from src.core.database import get_valkey_client, valkey_available
import utils.logger as logger

from .connection import Connection, ConnectionState
from .boundaries import (
    MAX_REPLAY_EVENT_BYTES,
    MAX_SESSION_REPLAY_BYTES,
    bounded_batch,
    payload_size,
)
from .intents import PRIVILEGED_INTENTS, filter_event_by_intents, validate_intents


#: Private key under which a recorded replay frame carries the authoritative
#: ``(server_id, channel_id)`` scope it was dispatched for. It lives on the
#: frame's top level (never inside ``d``), is stripped before any frame is sent
#: on the wire, and is only ever written by ``SessionManager.record_event``.
REPLAY_SCOPE_KEY = "__gateway_authz_scope"

#: Bounded lease (milliseconds converted from seconds) for a connection's
#: entry in the cross-worker Valkey registry. A live socket refreshes this
#: lease on a gateway HEARTBEAT once the deadline is due (past its
#: half-life; see ``_valkey_refresh_connection_lease``). A worker that dies
#: without publishing an offline/disconnect event stops refreshing it, so
#: sibling workers prune
#: its ghost member after this window instead of treating it as live for the
#: whole 24h safety TTL (which also keeps getting pushed out by new adds).
CONNECTION_LEASE_TTL_S = 120

#: Hash tag shared by every connection-coordination key (info hashes, the
#: live-socket gauge and the per-user registry). Redis Cluster refuses a
#: multi-key command or Lua script unless every key hashes to the same slot,
#: and this family is used that way in two places: the atomic teardown script
#: (info hash + counter + registry member in one EVAL) and the owner-scan
#: script (many info hashes in one EVAL). ``{conn}`` pins the whole family to
#: one slot. This does not lose horizontal scale: the gauge is already a
#: single hot key on every connect/disconnect, and the number of gateway
#: connections is bounded by the total-connection ceiling.
CONNECTION_KEY_TAG = "{conn}"

#: Shared gauge of live gateway sockets, incremented on registration and
#: decremented by the atomic unregister script. It carried NO TTL, so the
#: increment of every worker that crashed (or whose registry member was
#: pruned as a ghost) leaked forever: the counter only ever drifted upward
#: for the lifetime of the broker. Give it the same 24h safety TTL as the
#: per-user registry SET below, refreshed on every registration, so a
#: crashed fleet's leaked increments self-heal instead of accumulating.
TOTAL_CONNECTIONS_COUNTER_KEY = f"{CONNECTION_KEY_TAG}:stats:total_connections"
TOTAL_CONNECTIONS_STATS_TTL_S = 86400

#: Upper bound on how many global connection members one count check may
#: inspect and prune. Keeps orphan cleanup O(bounded) per call.
MAX_CONNECTION_ORPHANS_PER_CHECK = 64

#: Hard cap on members of the cross-worker ``gateway:connections:<uid>`` SET.
#: The read-side orphan prune above only runs on a count, and every add pushes
#: out the whole-key 24h safety TTL, so a single large fan-out across workers
#: could otherwise grow the shared key without bound on every worker between
#: counts. Bound the key on the WRITE side as well. Losing a registry member
#: only lowers the global socket count for that connection; it cannot drop the
#: socket or its resumable session.
MAX_GLOBAL_CONNECTIONS_PER_USER = 256
#: Maximum members packed into one registry SREM while capping the shared set.
_CONNECTION_REGISTRY_SREM_CHUNK = 100

#: Request-path counts must never materialise the whole shared registry SET.
#: SSCAN it in small pages and stop after a bounded number of members/pages.
#: The write side hard-caps the key at ``MAX_GLOBAL_CONNECTIONS_PER_USER``, so a
#: larger key can only come from a peer running older code or writing it directly.
_CONNECTION_REGISTRY_SCAN_PAGE = 64
_CONNECTION_REGISTRY_SCAN_CAP = MAX_GLOBAL_CONNECTIONS_PER_USER
_CONNECTION_REGISTRY_SCAN_PAGES = (
    _CONNECTION_REGISTRY_SCAN_CAP + _CONNECTION_REGISTRY_SCAN_PAGE - 1
) // _CONNECTION_REGISTRY_SCAN_PAGE

#: Atomic cross-worker connection teardown. Releasing a socket mutates three
#: related shared keys: the authoritative ``conn:<id>:info`` hash, the global
#: ``stats:total_connections`` counter and this user's registry SET member.
#: Issued as three separate round trips, a broker failure after the first left
#: a partial teardown sibling workers could observe -- e.g. the info hash gone
#: while the registry member and counter still claimed the socket was live, or
#: the counter decremented while the member survived. One Lua script is atomic
#: (all keys or none), so a script error can never expose a half-released
#: connection. KEYS are prefixed by ``eval_lua`` like every other Valkey
#: command, so the same key shapes are used here as on the read paths. Every
#: key in the family carries the ``{conn}`` hash tag (CONNECTION_KEY_TAG), so
#: Redis Cluster accepts this three-key script: a script may only touch keys
#: that hash to the slot it runs on.
#:
#: The counter's safety TTL is re-armed HERE as well. Registration refreshes it
#: (TOTAL_CONNECTIONS_STATS_TTL_S), but the teardown used to issue a bare DECR:
#: on a counter that had already expired -- the safety TTL itself, an eviction
#: under the documented ``allkeys-lru`` policy, or a broker restart -- DECR
#: re-creates the key with NO expiry, which is precisely the permanent-key leak
#: the TTL exists to prevent (and it leaves the live-socket gauge negative).
_UNREGISTER_CONNECTION_LUA = (
    """
-- Owner-token guard: the info hash's ``worker`` field is the lease token and
-- changes when a cross-worker RESUME hands the socket to a peer. A stale
-- worker that lost the lease must not tear down the successor's state. Fail
-- closed with NO mutations when the token is missing or does not match.
local owner = redis.call('HGET', KEYS[1], 'worker')
if not owner or owner ~= ARGV[2] then
    return 0
end
-- EVAL is atomic against other clients but NOT transactional: a command
-- error keeps every write issued before it. The gauge and the registry
-- member are peer-written auxiliaries that can be corrupt (wrong type, a
-- gauge that is not an integer), and an error after the info hash was
-- deleted would strand the connection -- the owner guard can never pass
-- again, so no retry can finish the teardown. Repair the gauge in place
-- and treat the registry removal as best-effort instead of aborting.
local gauge_ok, remaining = pcall(redis.call, 'DECR', KEYS[2])
if not gauge_ok then
    -- Unusable value: rebuild the gauge at the same honest baseline as
    -- the negative clamp below.
    redis.call('DEL', KEYS[2])
    redis.call('SET', KEYS[2], '0')
elseif remaining < 0 then
    -- A gauge of live sockets can never be negative: DECR just re-created a
    -- missing counter (expired/evicted), or a ghost member was pruned without
    -- its matching decrement. Clamp to an honest baseline for the next INCR.
    redis.call('SET', KEYS[2], '0')
end
-- Never leave the counter without an expiry, even when DECR re-created it.
redis.call('EXPIRE', KEYS[2], %d)
-- The SREM count is NOT the teardown's success signal. A cross-worker
-- RESUME (``_valkey_drop_connection_member``), the registry write cap or a
-- ghost-lease prune can already have removed this member, so SREM returns 0
-- even though the guard passed and the info hash/counter were just released.
-- Reporting that 0 as failure made ``remove_connection`` retain local
-- ownership forever (the info hash is gone, so no retry can ever pass the
-- guard): the worker's ``_connections`` registry then grew until it hit the
-- total-connection ceiling. The guard passing means the release is complete.
-- A corrupt registry set is left untouched (it is already unusable) rather
-- than letting SREM abort the teardown.
pcall(redis.call, 'SREM', KEYS[3], ARGV[1])
redis.call('DEL', KEYS[1])
return 1
"""
    % TOTAL_CONNECTIONS_STATS_TTL_S
)

#: Owner-guarded lease refresh for the heartbeat path, in ONE atomic script
#: like the unregister teardown above. The previous HGET(owner) -> HSET ->
#: EXPIRE sequence was three round trips: a cross-worker RESUME landing
#: between the owner check and the write handed the socket to a peer, and
#: the stale worker then extended the SUCCESSOR's lease (rewriting its
#: deadline and re-arming the hash TTL), keeping a lease alive that its new
#: owner alone should control. Here the token comparison, the extend-only
#: deadline (never below a plausible stored high-water stamp; ARGV[2] is our
#: candidate and ARGV[4] the plausibility ceiling), the HSET and the EXPIRE
#: run atomically: a mismatched or missing token mutates nothing. KEYS[1]
#: carries the ``{conn}`` hash tag like the rest of the family, so Redis
#: Cluster accepts the script.
_REFRESH_CONNECTION_LEASE_LUA = """
local owner = redis.call('HGET', KEYS[1], 'worker')
if not owner or owner ~= ARGV[1] then
    return 0
end
local deadline = ARGV[2]
local ceiling = tonumber(ARGV[4])
local existing_raw = redis.call('HGET', KEYS[1], 'expires_at')
local existing = tonumber(existing_raw)
-- Extend-only, but only inside the plausible horizon: a peer-written stamp
-- beyond ARGV[4] is corrupt (see CONNECTION_LEASE_MAX_AHEAD_MS) and must be
-- replaced by our bounded deadline instead of being resurrected forever.
if existing and existing > (tonumber(deadline) or 0) and (ceiling == nil or existing <= ceiling) then
    deadline = existing_raw
end
redis.call('HSET', KEYS[1], 'expires_at', deadline)
redis.call('EXPIRE', KEYS[1], ARGV[3])
return 1
"""


#: Cross-worker gateway connection registry. This namespace must never begin
#: with ``user:``: the user-facing cache-eviction globs ``user:*<uid>*`` and
#: ``user:<uid>*`` are handed to ``invalidate_pattern``, which SCANs and
#: bulk-DELETEs every matching Valkey key. A registry keyed
#: ``user:<uid>:connections`` was therefore wiped by an unrelated avatar or
#: profile update on any node, dropping the global per-user connection count
#: (and the bounded ghost-lease bookkeeping) until sockets re-registered.
#: ``gateway:connections:`` cannot match those globs.
CONNECTION_REGISTRY_PREFIX = f"{CONNECTION_KEY_TAG}:gateway:connections:"


def connection_registry_key(user_id: int) -> str:
    """Key of the cross-worker gateway connection set for ``user_id``."""
    return f"{CONNECTION_REGISTRY_PREFIX}{user_id}"


def connection_info_key(connection_id: str) -> str:
    """Key of the cross-worker gateway connection record for ``connection_id``.

    Carries the family hash tag so every key touched by the multi-key
    teardown/owner scripts lands in one cluster slot (see
    :data:`CONNECTION_KEY_TAG`).
    """
    return f"{CONNECTION_KEY_TAG}:conn:{connection_id}:info"


def _bounded_registry_members(client: Any, key: str) -> tuple:
    """Return ``(members, complete)`` for the shared connection-registry SET.

    ``gateway:connections:<uid>`` is written by every worker, so one large key
    used to be read into a full Python set on every worker that counted sockets
    for the admission decision. Read it with paged ``SSCAN`` instead: each page
    is capped and the scan stops after a bounded number of members/pages. A
    truncated or failed scan is reported as incomplete so the caller fails
    closed instead of undercounting and admitting another socket.

    A client with no SSCAN surface degrades to the legacy SMEMBERS read and is
    reported complete, so older brokers/clients keep their existing behaviour.
    """
    scan = getattr(client, "sscan", None)
    if not callable(scan):
        return set(client.smembers(key)), True

    members: Set[Any] = set()
    cursor = 0
    pages = 0
    while True:
        try:
            result = scan(key, cursor, count=_CONNECTION_REGISTRY_SCAN_PAGE)
        except Exception:
            # Broker error: no trustworthy view of the set -> fail closed.
            return set(), False
        try:
            # ``callable()`` narrows the looked-up attribute to an untyped
            # callable, so the SSCAN ``(cursor, members)`` pair is asserted here.
            raw_cursor, raw_batch = cast(Tuple[Any, Iterable[Any]], result)
            next_cursor = int(raw_cursor)
            batch_iter = iter(raw_batch)
        except (TypeError, ValueError):
            # Not a real SSCAN implementation (e.g. a loose stub): keep the
            # legacy read rather than changing behaviour for that client.
            return set(client.smembers(key)), True
        for member in batch_iter:
            if len(members) >= _CONNECTION_REGISTRY_SCAN_CAP:
                return members, False
            members.add(member)
        cursor = next_cursor
        if cursor == 0:
            return members, True
        pages += 1
        if pages >= _CONNECTION_REGISTRY_SCAN_PAGES:
            return members, False


def _now_ms() -> int:
    """Wall-clock milliseconds, used only for connection lease deadlines."""
    return int(time.time() * 1000)


def _bounded_lease_deadline_ms(raw: Any, now: int) -> Optional[int]:
    """Return a peer-written lease deadline only when it is plausibly live.

    ``conn:<id>:info.expires_at`` is written by every worker that registers,
    heartbeats or RESUMEs the socket, so it is untrusted here. A healthy
    writer stores its own ``now + CONNECTION_LEASE_TTL_S``; with the bounded
    cross-worker clock skew that is at most ``CONNECTION_LEASE_MAX_AHEAD_MS``
    ahead of our clock. Anything further out is corrupt, not proof of life:
    trusting it would keep a dead worker's registry member counted --
    consuming the per-user connection quota and suppressing the offline
    transition -- and the heartbeat due-check would never consider it due,
    so the info hash TTL would never be re-armed either. Expired and
    non-integer stamps are not proof of life either.
    """
    if isinstance(raw, bool):
        return None
    try:
        value = int(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    if value <= now or value - now > CONNECTION_LEASE_MAX_AHEAD_MS:
        return None
    return value


def _connection_lease_deadline_ms(client: Any, info_key: str, now: int) -> int:
    """Derive a shared connection-lease deadline from the stored high-water stamp.

    ``conn:<id>:info.expires_at`` is written by EVERY worker that touches the
    connection: the owning node at registration, its heartbeat refreshes, and
    a sibling node when the socket RESUMEs there. It is one shared Valkey
    field, not per-worker state. A worker whose wall clock lags the stamp left
    by another worker must not rewrite it with its own ``now + TTL`` -- that
    shortens the shared window and makes a still-live socket look like a
    crashed worker's ghost, so siblings SREM it and suppress the online/offline
    transition. Use the greatest known deadline instead: the lease can only
    ever be extended, never reset backwards.

    Only a deadline a healthy peer could have written counts as known
    (``_bounded_lease_deadline_ms``): an out-of-range stamp is corrupt and is
    replaced by our own candidate instead of being propagated forever.
    """
    candidate = now + CONNECTION_LEASE_TTL_S * 1000
    try:
        existing = _bounded_lease_deadline_ms(client.hget(info_key, "expires_at"), now)
        if existing is not None and existing > candidate:
            return existing
    except Exception:
        # An unreadable stamp must not block a lease refresh; keep our own
        # candidate (the prior fail-open behaviour).
        pass
    return candidate


def _replay_scope_id(value: Any) -> Optional[int]:
    """Coerce a recorded scope id to int (bools/unparseable values -> None)."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _safe_resume_intents(raw: Any) -> int:
    """Return the intent mask a resumed connection is allowed to use.

    IDENTIFY creates sessions only with a validated, non-privileged intent
    mask.  A gateway session, however, deliberately outlives its socket and
    may be hydrated from another worker's persisted (Valkey) payload, so the
    mask cached on it is untrusted at resume time: it can be stale (created
    before privileged intents required approval) or corrupted.  Restoring it
    verbatim would let a resumed session regain privileged event visibility
    (GUILD_MEMBERS / GUILD_PRESENCES / MESSAGE_CONTENT) that it could no
    longer obtain at IDENTIFY -- a privilege re-escalation via RESUME.

    Fail closed: an invalid mask grants nothing, and privileged bits are
    always stripped.  This only ever *reduces* the mask, so no existing
    check is weakened.
    """
    if not isinstance(raw, int) or isinstance(raw, bool) or not validate_intents(raw):
        return 0
    return raw & ~PRIVILEGED_INTENTS


def _replay_event_allowed(payload: Any, intents: int) -> bool:
    """Re-apply the intent gate to a frame restored from a replay buffer.

    A gateway session outlives its socket and may be hydrated from a persisted
    payload recorded under a wider (privileged) intent mask. RESUME strips
    privileged bits before handing the mask to the new connection, but the
    replay buffer is restored verbatim: without a second gate here replay
    re-escalates event visibility that IDENTIFY/RESUME deliberately deny.
    Known event types are re-checked against the *current* mask and fail
    closed; unrecognised ``t`` values carry no intent requirement at dispatch
    time either, so they keep the existing behaviour.
    """
    from src.core.events.models import Event
    from src.core.events.types import EventType

    if not isinstance(payload, dict):
        return False
    name = payload.get("t")
    if not isinstance(name, str):
        return True
    try:
        event_type = EventType(name)
    except ValueError:
        return True
    data = payload.get("d")
    if not isinstance(data, dict):
        data = {}

    def _as_id(value: Any) -> Optional[int]:
        if value is None or isinstance(value, bool):
            return None
        try:
            return int(value)
        except (TypeError, ValueError, OverflowError):
            return None

    server_id = _as_id(data.get("server_id"))
    if server_id is None:
        server_id = _as_id(data.get("guild_id"))
    channel_id = _as_id(data.get("channel_id"))
    # The recorded frame carries the authoritative routing scope stamped at
    # dispatch time (``REPLAY_SCOPE_KEY``; stripped again before the wire).
    # ``d`` does not carry it for every producer -- a guild TYPING_START has
    # only ``channel_id`` -- so classifying from ``d`` alone treated a guild
    # typing frame as a DM one: it was pruned for a client holding exactly
    # GUILD_MESSAGE_TYPING, and could be delivered to a DM-typing-only client
    # that never requested the guild intent. Prefer the stamped scope; fall
    # back to ``d`` for frames recorded before it existed.
    scope = payload.get(REPLAY_SCOPE_KEY)
    if isinstance(scope, (list, tuple)) and len(scope) == 2:
        server_id = _as_id(scope[0])
        channel_id = _as_id(scope[1])
    event = Event(
        event_type=event_type,
        data=data,
        server_id=server_id,
        channel_id=channel_id,
    )
    return filter_event_by_intents(event, intents)


# Sentinel for a value whose serialized size cannot be proven from a cheap
# structural key (anything ``json.dumps`` would route through ``default=str``).
# Such events are always re-measured with ``payload_size`` so the cache can
# never weaken the byte guard.
_UNCACHEABLE = object()

_JSON_SCALARS = (bool, int, float, str)


def _size_key(value: Any) -> Any:
    """Cheap stand-in whose equality mirrors ``payload_size`` for JSON data.

    Two values with equal ``_size_key`` serialize to the same JSON bytes under
    ``payload_size`` (same keys, same string contents, same container shape),
    so a cached size stays valid as long as the key matches. Strings are held
    by reference, not copied: comparing an unchanged key is O(1) per string
    thanks to CPython's identity shortcut. Non-JSON values (custom objects,
    tuples, non-string dict keys, ...) yield ``_UNCACHEABLE`` and force a real
    measurement, so no unusual payload can slip past the cap on a stale key.
    """
    if value is None or type(value) in _JSON_SCALARS:
        return value
    if isinstance(value, dict):
        parts = []
        for key, item in value.items():
            if not isinstance(key, str):
                return _UNCACHEABLE
            sub = _size_key(item)
            if sub is _UNCACHEABLE:
                return _UNCACHEABLE
            parts.append((key, sub))
        return ("dict", tuple(parts))
    if isinstance(value, list):
        parts = []
        for item in value:
            sub = _size_key(item)
            if sub is _UNCACHEABLE:
                return _UNCACHEABLE
            parts.append(sub)
        return ("list", tuple(parts))
    return _UNCACHEABLE


#: Hard ceiling on sessions retained in this worker's local map. Sessions
#: must outlive their socket so a client can RESUME, and ``remove_connection``
#: deliberately does not drop them. ``cleanup_stale_sessions`` exists but is
#: only ever called from tests (no production janitor), so without a cap a
#: single ticket-holding client can grow ``_sessions`` and its replay buffers
#: without bound by churning IDENTIFY on short-lived sockets. Over the cap we
#: evict the least-recently-active session; denying an occasional RESUME is the
#: safe direction versus unbounded memory growth.
MAX_LOCAL_SESSIONS = 8192

#: Hard ceiling on sockets tracked by one worker's ``_connections`` registry,
#: including sockets that have NOT yet sent IDENTIFY. The per-user cap cannot
#: bound an anonymous flood: the public gateway endpoint registers every
#: accepted socket before authentication, and a client that never identifies
#: still costs a Connection, an outbound batch queue and a heartbeat task.
#: The handshake throttle only limits the RATE of upgrades, so without this
#: ceiling an attacker can keep unbounded sockets alive with one heartbeat per
#: interval. Over-capacity registrations are refused (fail closed).
MAX_TOTAL_CONNECTIONS = 10_000


class ConnectionCapacityExceeded(Exception):
    """The worker is at its hard connection ceiling; refuse the new socket."""


#: Absolute ceiling on a resumable gateway session's lifetime, measured from
#: its persisted ``created_at_epoch``. The inactivity timeout
#: (``session_timeout_ms``) and the Valkey TTL are both refreshed on every
#: resume/dispatch, so on their own they let a session created under an older
#: authorization state (before a demotion, ban or guild/artifact/SUM
#: membership change) be revived indefinitely. This cap bounds that window:
#: a session older than the ceiling is refused at RESUME and dropped from the
#: shared store, so a stale authorization context cannot be replayed forever.
MAX_SESSION_LIFETIME_MS = 7 * 24 * 60 * 60 * 1000  # 7 days

#: Small tolerance for wall-clock skew between workers: a persisted creation
#: time slightly in the future is fine, a wildly future-dated one fails closed.
MAX_SESSION_CREATION_SKEW_MS = 60 * 1000

#: Upper bound on a peer-written connection-lease deadline. A healthy worker
#: stores at most its own ``now + CONNECTION_LEASE_TTL_S``, and its clock may
#: lead ours by the skew tolerance above. A stamp beyond this horizon cannot be
#: proof of life (see ``_bounded_lease_deadline_ms``): trusting it would pin a
#: dead worker's registry member -- defeating ghost eviction and the per-user
#: connection quota -- and stop heartbeats from re-arming the info hash TTL.
CONNECTION_LEASE_MAX_AHEAD_MS = (
    CONNECTION_LEASE_TTL_S * 1000 + MAX_SESSION_CREATION_SKEW_MS
)

#: Sentinel for "no auth-session expectation was supplied" to
#: ``can_resume_session``. Distinct from ``None``, which is a real
#: expectation carried by bot tokens (they have no auth session).
_UNSET_AUTH_SESSION = object()


def _auth_session_binding_matches(
    session_auth_session_id: Any, presented_auth_session_id: Any
) -> bool:
    """Whether a RESUME presenter may take over a gateway session.

    A gateway session is created under one *auth* session
    (``auth_sessions.id``, recorded on the connection at IDENTIFY). A
    presenter whose verified token belongs to a *different* auth session
    of the same user must not resume it: single-session revoke closes the
    originating login's sockets, but nothing removed the gateway session
    itself, so a same-user/different-login token could otherwise resurrect
    it and replay frames buffered for the revoked login -- disclosure a
    fresh IDENTIFY under the new login would not grant.

    ``None`` on either side means "unbound" (bot tokens, sessions created
    before this binding existed, or direct test constructions) and is
    allowed for compatibility; the first authenticated resume then heals
    an unbound session to the presenter's binding. Two present values
    must be equal (compared by string form so an int snowflake and its
    JSON string twin still match).
    """
    if session_auth_session_id is None or presented_auth_session_id is None:
        return True
    return str(session_auth_session_id) == str(presented_auth_session_id)


@dataclass
class Session:
    """Represents a resumable gateway session."""

    session_id: str
    user_id: int
    sequence: int = 0
    intents: int = 0
    created_at: float = field(default_factory=time.monotonic)
    created_at_epoch: float = field(default_factory=time.time)
    last_activity: float = field(default_factory=time.monotonic)
    # Wall-clock timestamp is persisted so a session can be resumed by a
    # different worker. ``last_activity`` remains monotonic for local checks.
    last_activity_epoch: float = field(default_factory=time.time)
    connection_id: Optional[str] = None
    replay_events: List[Dict[str, Any]] = field(default_factory=list)
    max_replay_events: int = 100
    # Highest sequence that has left the replay window: evicted oldest-first
    # once the count/byte budget overflowed, dropped as oversized, or dropped
    # during hydration. A RESUME cursor below this can never receive a
    # complete replay, so it is refused (INVALID_SESSION -> re-IDENTIFY)
    # instead of resuming into a silent gap. Persisted in the shared snapshot
    # so a sibling worker reaches the same verdict.
    replay_floor: int = 0
    # Running serialized size of ``replay_events``, maintained by
    # ``add_replay_event`` and rebuilt in ``__post_init__`` so foreign state
    # (cross-worker hydration) cannot smuggle an oversized buffer past the
    # total-byte ceiling.
    replay_bytes: int = field(default=0, repr=False)
    # Version of the shared ``gateway:session:<id>`` snapshot this object is
    # based on (-1 when no shared record existed yet). Carried through
    # hydration and advanced only by a successful compare-and-set write, so a
    # worker holding an older snapshot cannot overwrite a newer sibling write.
    shared_version: int = -1
    # The *auth* session id (``auth_sessions.id``) this gateway session was
    # created under, copied from the connection's verified binding at
    # IDENTIFY time. ``None`` for bot-token sessions (bots carry no auth
    # session) and for legacy/direct constructions. RESUME refuses a
    # presenter whose verified token is bound to a different auth session
    # (see ``_auth_session_binding_matches``); persisted in the shared
    # snapshot so a cross-worker resume enforces the same binding. This is
    # an identifier, not a credential: presenting it alone proves nothing,
    # the RESUME token is still verified first.
    auth_session_id: Any = None
    # Per-event size cache, aligned index-for-index with ``replay_events``.
    # Each entry is ``(signature, size)`` where ``signature`` is a cheap
    # structural key; ``_UNCACHEABLE`` signatures re-measure on use. The cache
    # is validated against the live buffer before every read, so a caller that
    # mutates ``replay_events`` directly falls back to the real ``payload_size``
    # guard instead of trusting a stale size. Kept per instance (never shared)
    # so one session's measurements can never leak into another's resume.
    _replay_size_cache: List[tuple] = field(default_factory=list, repr=False)
    # SHA-256 of the shared ``gateway:session:<id>`` snapshot this object is
    # based on (None when unknown: no shared read yet, a client without a raw
    # GET, or a direct construction). It is local metadata only -- never
    # persisted in ``_session_to_payload`` -- and lets a repeated read of the
    # SAME snapshot skip the bounded JSON decode: identical raw bytes prove
    # the record (version included) did not change, which is exactly what the
    # decode would re-establish. A peer write changes the bytes, so the
    # digest mismatches and the normal decode/merge path runs.
    _shared_raw_digest: Optional[bytes] = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        # A corrupted/persisted limit must not turn the replay buffer into an
        # unbounded list (or a zero-length one that silently drops history).
        try:
            self.max_replay_events = bounded_batch(self.max_replay_events, default=100)
        except ValueError:
            self.max_replay_events = 100
        # The replay floor is peer-written on the hydration path: require the
        # plain non-negative int the writer emits instead of letting a
        # bool/float/str install a bogus loss watermark.
        if type(self.replay_floor) is not int or self.replay_floor < 0:
            self.replay_floor = 0
        # Events supplied at construction never passed through
        # ``add_replay_event``. This is the cross-worker hydration path in
        # particular: apply the same guards before any of them can be replayed
        # to a resuming client. ``sanitize_replay_events`` returns a fresh list
        # so a foreign/mutable payload cannot alias the session's buffer.
        if self.replay_events:
            supplied_events = self.replay_events
            kept, sizes = self._sanitize_with_sizes(
                supplied_events, self.max_replay_events
            )
            self.replay_events = kept
            # Frames sanitize dropped (count/byte eviction, oversized or
            # malformed entries) can never be replayed again. Record the
            # highest well-formed sequence among them so a cursor below it is
            # refused instead of silently skipping those frames. A sequence
            # still present in the kept buffer (a deduped duplicate) is not a
            # loss.
            kept_sequences = {
                event["s"]
                for event in kept
                if isinstance(event, dict) and type(event.get("s")) is int
            }
            if isinstance(supplied_events, (list, tuple)):
                for event in supplied_events:
                    if not isinstance(event, dict):
                        continue
                    supplied_sequence = event.get("s")
                    if (
                        type(supplied_sequence) is int
                        and supplied_sequence not in kept_sequences
                        and supplied_sequence > self.replay_floor
                    ):
                        self.replay_floor = supplied_sequence
            # Build the cache from the sizes sanitize already measured: no
            # second serialization of the whole buffer (the old code did one
            # pass here after sanitize's pass).
            self._replay_size_cache = [
                (_size_key(event), size) for event, size in zip(kept, sizes)
            ]
            self.replay_bytes = sum(sizes)
        else:
            self._replay_size_cache = []
            self.replay_bytes = 0
        # The watermark must never lag the buffer it ships with, and must
        # itself be the plain int every consumer (and the peer snapshot
        # decode) requires: a session constructed with buffered frames but
        # a stale ``sequence`` (direct construction, or a local copy
        # assembled by ``_merge_shared_session``) would seed a resuming
        # socket's counter and replay ceiling below frames already
        # buffered, reissuing their ``s`` on the next live dispatch, and a
        # malformed mark (bool/float/str assigned outside the validated
        # decode path) would propagate verbatim. Hydration reconciled the
        # lag at decode time only; enforce it here, at the boundary every
        # construction path passes through. Kept frames all carry a
        # plain-int ``s`` (sanitize dropped the rest).
        self._raise_sequence_to_buffered_max()
        # The floor names frames that once existed, so the high-water mark can
        # never sit below it (a corrupt peer snapshot could claim otherwise).
        if self.replay_floor > self.sequence:
            self.sequence = self.replay_floor

    @staticmethod
    def _sanitize_with_sizes(
        events: object, max_events: int
    ) -> tuple[List[Dict[str, Any]], List[int]]:
        """Bounded sanitize that also returns each kept event's measured size.

        Keeping the measurement lets hydration seed the size cache in a single
        pass instead of serializing the buffer twice.
        """
        # A deque keeps the eviction loop O(1) per step.  With plain lists,
        # ``kept.pop(0)`` / ``sizes.pop(0)`` shifted every surviving entry on
        # each eviction, making a wide hydration O(n^2) in the event count.
        # Convert back to lists at the boundary so callers keep the exact same
        # return type.
        limit = max(1, int(max_events))
        if not isinstance(events, (list, tuple)):
            return [], []

        # First pass: drop every frame the replay read can neither order nor
        # safely send, and measure each survivor once. The sort below happens
        # BEFORE the bounded window: a peer-written snapshot may list frames
        # out of sequence order, and evicting "oldest-first" from source order
        # would then discard the newest frames while keeping stale ones (and
        # leave the replay floor pointing at a frame still in the window).
        # ``index`` keeps the sort stable, so duplicate sequences still
        # collapse to their first source copy, exactly as before.
        candidates: List[tuple] = []
        for index, event in enumerate(events):
            if not isinstance(event, dict):
                continue
            # A replay frame can only be ordered against the client's acked
            # sequence (and deduped after a cross-worker merge) when it
            # carries a plain-int ``s``. A peer-written snapshot may carry a
            # missing/string/float/bool ``s``: comparing it against an int
            # raises TypeError on the resume path, and treating bool as 1
            # silently mis-orders the buffer. Drop such frames fail-closed.
            sequence = event.get("s")
            # ``type(...) is int``, not ``isinstance``: an int subclass
            # passes ``isinstance`` yet is not the plain int every ``s``
            # consumer (dispatcher ceiling included) requires, and its
            # comparisons cannot be trusted. Drop it like bool/float/str.
            if type(sequence) is not int:
                continue
            size = payload_size(event)
            if size > MAX_REPLAY_EVENT_BYTES:
                logger.warning(
                    f"Dropping oversized replay event during session hydration "
                    f"(>{MAX_REPLAY_EVENT_BYTES} bytes)"
                )
                continue
            candidates.append((sequence, index, event, size))
        candidates.sort(key=lambda candidate: (candidate[0], candidate[1]))

        kept: deque = deque()
        sizes: deque = deque()
        total = 0
        seen_sequences: set = set()
        for sequence, _index, event, size in candidates:
            # Collapse duplicate sequences (the same frame recorded on two
            # workers, or merged twice) to the first copy, so RESUME never
            # puts one ``s`` on the wire twice.
            if sequence in seen_sequences:
                continue
            while kept and (
                len(kept) >= limit or total + size > MAX_SESSION_REPLAY_BYTES
            ):
                kept.popleft()
                total -= sizes.popleft()
            if total + size > MAX_SESSION_REPLAY_BYTES:
                continue
            kept.append(event)
            sizes.append(size)
            seen_sequences.add(sequence)
            total += size
        return list(kept), list(sizes)

    @staticmethod
    def sanitize_replay_events(events: object, max_events: int) -> List[Dict[str, Any]]:
        """Return a bounded, well-formed replay list from untrusted ``events``.

        Drops non-dict entries and per-event oversized frames, and evicts the
        oldest entries until the list fits both ``max_events`` and the total
        ``MAX_SESSION_REPLAY_BYTES`` budget. Fail closed: anything that cannot
        be measured is dropped rather than replayed.
        """
        kept, _ = Session._sanitize_with_sizes(events, max_events)
        return kept

    def _raise_sequence_to_buffered_max(self) -> None:
        """Raise ``sequence`` to the newest buffered plain-int ``s``.

        Construction and ``add_replay_event`` maintain this invariant for
        frames arriving through them, but a buffer assembled or mutated
        outside those paths (a stale copy appended to directly, an aliased
        event dict whose ``s`` was rewritten) can lag ``sequence`` again.
        Consumers that seed a socket counter/replay ceiling from
        ``sequence`` or publish it in a shared snapshot must reconcile
        first, or the lagging mark reissues a buffered ``s`` live and cuts
        that frame out of the replay window. Malformed ``s`` values are
        ignored exactly as on the replay read path, and the mark never
        moves backwards (frames evicted from the window leave it
        legitimately ahead of the buffer).

        A malformed mark itself (bool/float/str/negative assigned outside
        the validated decode path) is healed rather than propagated:
        bailing here left it verbatim for ``_session_to_payload`` to
        publish -- a value the peer decode rejects, making the whole
        snapshot unresumable -- and for the bare ``max()`` folds in merge
        and resume to install or crash on. The heal base is ``0``, so the
        result is at least the newest buffered plain-int frame.

        ``type(...) is int``, not ``isinstance``: an int subclass mark
        (installed by the add/record folds from a frame's ``s``, or by a
        hydrated buffer) passes ``isinstance`` yet is not the plain int
        the resume ceiling requires -- ``resume_session`` seeds
        ``resume_replay_ceiling`` from this mark and the dispatcher
        type-is-int guard discards a subclass ceiling, widening replay
        to frames already delivered live. It also cannot be trusted in
        comparisons (a subclass may override them). Such marks heal
        from the newest buffered plain-int frame, like every other
        malformed mark.
        """
        current = self.sequence
        if type(current) is not int:
            current = 0
        buffered_max = 0
        events = self.replay_events
        if isinstance(events, (list, tuple)):
            for event in events:
                if isinstance(event, dict):
                    event_sequence = event.get("s")
                    if type(event_sequence) is int and event_sequence > buffered_max:
                        buffered_max = event_sequence
        self.sequence = max(current, buffered_max)

    def _replay_sizes_current(self) -> Optional[List[Optional[int]]]:
        """Validate the size cache against the live buffer.

        Returns a per-index list of cached sizes (``None`` for entries that
        must be re-measured), or ``None`` if the buffer was changed externally
        and no cached size may be trusted. External mutation is detected by a
        length mismatch or by a changed structural signature (whose string
        contents point at the same objects, so validation stays cheap).
        """
        events = self.replay_events
        cache = self._replay_size_cache
        if len(cache) != len(events):
            return None
        sizes: List[Optional[int]] = []
        for event, (signature, size) in zip(events, cache):
            if not isinstance(event, dict):
                return None
            if signature is _UNCACHEABLE:
                sizes.append(None)
                continue
            if _size_key(event) != signature:
                return None
            sizes.append(size)
        return sizes

    def add_replay_event(self, event: Dict[str, Any]) -> None:
        """Add an event to the replay buffer.

        The buffer is bounded by count (``max_replay_events``) and by the
        total ``MAX_SESSION_REPLAY_BYTES`` budget: once either is exceeded the
        oldest entry is evicted, so a long disconnect can never miss more than
        the window and a single session cannot amplify into an unbounded replay
        frame. Eviction is logged at WARNING so replay gaps are observable.
        """
        # A caller may have mutated ``replay_events`` directly since the last
        # write. Rebuild only when the cache no longer aligns (length changed);
        # content-level changes are re-validated on every resume read below.
        if len(self._replay_size_cache) != len(self.replay_events):
            self._rebuild_replay_size_cache()
        # Heal a malformed mark already installed on the session (assigned
        # outside the validated folds) before anything reads or folds it:
        # the raise below only ever *raised* a plain-int mark, so an int
        # subclass (or bool/str/float) mark survived this primitive
        # verbatim -- and could sit below a plain frame just buffered
        # under a lying-low subclass -- breaking the high-water invariant
        # this method documents. Every sibling fold (construction, merge,
        # persist, resume, record) re-bases such a mark on the newest
        # buffered plain-int ``s`` via ``_raise_...``; do the same here.
        # The scan runs only on the malformed path, never the hot one,
        # and healing at entry also covers the oversized-drop return.
        if type(self.sequence) is not int:
            self._raise_sequence_to_buffered_max()
        # Never queue an oversized frame for later replay: a single huge
        # event would be re-sent to every resuming connection. Use the shared
        # size helper so the guard matches hydration and every other boundary.
        size = (
            payload_size(event)
            if isinstance(event, dict)
            else MAX_REPLAY_EVENT_BYTES + 1
        )
        if size > MAX_REPLAY_EVENT_BYTES:
            # The frame was delivered live but can never be replayed, so a
            # cursor below its sequence is just as unrecoverable as after an
            # eviction.
            dropped_sequence = event.get("s") if isinstance(event, dict) else None
            if type(dropped_sequence) is int and dropped_sequence > self.replay_floor:
                self.replay_floor = dropped_sequence
            logger.warning(
                f"Session {self.session_id}: dropping oversized replay event "
                f"(>{MAX_REPLAY_EVENT_BYTES} bytes)"
            )
            return
        self.replay_events.append(event)
        self._replay_size_cache.append((_size_key(event), size))
        self.replay_bytes += size
        # Keep the high-water mark at or above every buffered frame.
        # ``record_event`` raises ``sequence`` itself, but this primitive is
        # also the recording path for ``_merge_shared_session`` (appending a
        # stale local worker's frames onto the shared snapshot) and for
        # direct callers; without this, a frame appended here could sit
        # above a lagging ``sequence`` that merge then persists verbatim
        # (``max(shared.sequence, local.sequence)``), so a later RESUME on
        # the merged copy seeds its counter/ceiling under that frame and
        # reissues its ``s`` live. Only a plain-int ``s`` can be ordered;
        # malformed frames keep the existing fail-closed read behaviour.
        event_sequence = event.get("s") if isinstance(event, dict) else None
        # ``type(...) is int`` on both sides: a subclass ``s`` assigned
        # verbatim here survived every later ``isinstance`` heal and
        # seeded a subclass ceiling at resume (see ``_raise_...``).
        if (
            type(event_sequence) is int
            and type(self.sequence) is int
            and event_sequence > self.sequence
        ):
            self.sequence = event_sequence
        evicted = False
        while self.replay_events and (
            len(self.replay_events) > self.max_replay_events
            or self.replay_bytes > MAX_SESSION_REPLAY_BYTES
        ):
            dropped = self.replay_events.pop(0)
            _, dropped_size = self._replay_size_cache.pop(0)
            self.replay_bytes -= dropped_size
            # Remember the newest sequence that left the window: a later
            # RESUME cursor below it can no longer be replayed completely.
            dropped_sequence = dropped.get("s") if isinstance(dropped, dict) else None
            if type(dropped_sequence) is int and dropped_sequence > self.replay_floor:
                self.replay_floor = dropped_sequence
            evicted = True
        if evicted and not getattr(self, "_replay_overflow_warned", False):
            self._replay_overflow_warned = True
            logger.warning(
                f"Session {self.session_id}: replay buffer overflow "
                f"(max {self.max_replay_events} events / "
                f"{MAX_SESSION_REPLAY_BYTES} bytes); oldest events evicted "
                f"and unrecoverable on resume"
            )

    def _rebuild_replay_size_cache(self) -> None:
        """Recompute the per-event cache and byte total from the buffer."""
        # The running total must be rebuilt alongside the cache: callers
        # reach this pass after ``replay_events`` was mutated directly, and
        # the eviction loop subtracts each evicted entry's size from
        # ``replay_bytes``. Leaving the stale total behind (it never counted
        # the directly appended entries) made that subtraction drive the
        # total negative, which silently disabled the
        # ``MAX_SESSION_REPLAY_BYTES`` ceiling for the rest of the session.
        cache: List[tuple] = []
        total = 0
        for event in self.replay_events:
            key = _size_key(event) if isinstance(event, dict) else _UNCACHEABLE
            size = payload_size(event)
            cache.append((key, size))
            total += size
        self._replay_size_cache = cache
        self.replay_bytes = total

    def get_replay_events(self, after_sequence: int) -> List[Dict[str, Any]]:
        """Get events after a specific sequence number.

        Final backstop: re-check the per-event ceiling here so even a caller
        that mutates ``replay_events`` directly cannot leak an oversized frame
        to a resuming client. Sizes are taken from a validated per-session
        cache; any external change to the buffer invalidates it and forces a
        full re-measure, so the guard is never weaker than ``payload_size``.
        """
        # The replay offset is the client's watermark, compared against
        # every buffered ``s`` below. Only a plain non-negative int may
        # offset the window: a string/``None`` mark raised ``TypeError``
        # mid-replay, ``True`` was silently read as ``1``, ``NaN`` replayed
        # the whole buffer by accident and ``inf`` replayed nothing
        # (silent loss). A malformed mark replays from the start of the
        # bounded buffer instead -- the same ``0`` fallback the gateway
        # applies when its own bound rejects the wire value -- so the
        # window can only widen to frames the buffer already holds.
        if type(after_sequence) is not int or after_sequence < 0:
            after_sequence = 0
        sizes = self._replay_sizes_current()
        result: List[Dict[str, Any]] = []
        seen_sequences: set = set()
        for index, event in enumerate(self.replay_events):
            if not isinstance(event, dict):
                continue
            # ``s`` is compared against the client's sequence, so a frame
            # whose sequence is not a plain int can never be ordered safely:
            # cross-worker hydration restores replay frames from a shared
            # snapshot written by a peer, and a string/float/bool ``s`` would
            # raise TypeError here (or silently mis-order) and tear down the
            # resuming connection instead of replaying the well-formed
            # frames around it. Every sibling consumer of ``s`` on the resume
            # path already type-guards it (``_merge_shared_session``, the
            # dispatcher replay ceiling); drop the frame fail-closed here.
            sequence = event.get("s", 0)
            if (
                type(sequence) is not int
                or sequence <= after_sequence
                or sequence in seen_sequences
            ):
                continue
            size = sizes[index] if sizes is not None else None
            if size is None:
                size = payload_size(event)
            if size <= MAX_REPLAY_EVENT_BYTES:
                seen_sequences.add(sequence)
                result.append(event)
        # Emit in sequence order even when the buffer was assembled out of
        # order (a legacy/peer-written snapshot that bypassed hydration, or a
        # caller mutating ``replay_events`` directly). ``s`` is the only
        # ordering key and the client applies frames in arrival order; every
        # entry here is a deduped plain-int sequence, so the sort is total.
        result.sort(key=lambda replay_event: replay_event["s"])
        return result

    def can_replay_from(self, after_sequence: int) -> bool:
        """Whether the bounded buffer still covers every frame after a cursor.

        ``replay_floor`` records the highest sequence that left the window
        (evicted oldest-first, dropped oversized, or dropped during
        hydration), so a cursor below it has irrecoverably missed frames and
        a RESUME would replay a partial window.  Cursors at or above it are
        complete.  Malformed cursors are not adjudicated here: callers bound
        or ignore them exactly as on every other resume path.
        """
        if type(after_sequence) is not int or after_sequence < 0:
            return True
        floor = self.replay_floor
        if type(floor) is not int or floor < 0:
            return True
        return after_sequence >= floor

    def prune_replay_events_for_intents(self, intents: int) -> None:
        """Drop buffered frames the resumed connection's mask no longer allows.

        A stale/corrupt persisted session may carry frames recorded under
        privileged intents. Once those intents are stripped at RESUME the
        frames must not be replayed, so heal the cached buffer here (the same
        way ``session.intents`` is healed) and keep the size cache and byte
        total aligned with the pruned list.
        """
        cache = self._replay_size_cache
        if len(cache) != len(self.replay_events):
            self._rebuild_replay_size_cache()
            cache = self._replay_size_cache
        kept_events = []
        kept_cache = []
        for event, entry in zip(self.replay_events, cache):
            if _replay_event_allowed(event, intents):
                kept_events.append(event)
                kept_cache.append(entry)
        self.replay_events = kept_events
        self._replay_size_cache = kept_cache
        self.replay_bytes = sum(size for _sig, size in kept_cache)

    def update_activity(self) -> None:
        """Update local and cross-worker activity timestamps."""
        self.last_activity = time.monotonic()
        self.last_activity_epoch = time.time()


# --- Bounded decode of the peer-writable shared session snapshot -----------
# ``gateway:session:<id>`` is written into shared Valkey by whichever worker
# recorded the session and read back by a sibling worker on RESUME. The old
# reader called ``get_json``, which feeds the raw text straight into an
# unbounded ``json.loads`` before the decoded mapping was installed into the
# process-local ``_sessions`` map (a resume/authz path). A stale, corrupt or
# peer-poisoned value therefore reached the authz path with no byte/shape bound.
# Decode under hard limits instead and return None on any violation, so the
# caller treats the value as a cache miss and does not resume the session.
MAX_SHARED_SESSION_BYTES = MAX_SESSION_REPLAY_BYTES + 256 * 1024
MAX_SHARED_SESSION_DEPTH = 16
MAX_SHARED_SESSION_NODES = 200_000
MAX_SHARED_SESSION_KEYS = 2_000
MAX_SHARED_SESSION_ITEMS = 20_000
MAX_SHARED_SESSION_KEY_CHARS = 256
# The owning connection id is a random server-generated token
# (``secrets.token_hex(16)`` -> 32 chars). Bound it generously before it is
# installed on a hydrated session; anything longer is corrupt/poisoned.
MAX_SHARED_CONNECTION_ID_CHARS = 128
# A single value may be as large as the whole snapshot budget. Capping it at
# the per-replay-event ceiling made the decoder reject the entire session for
# one oversized replay frame, defeating the per-event filter that
# ``Session.__post_init__`` applies (the event is dropped, the session lives).
MAX_SHARED_SESSION_STRING_CHARS = MAX_SESSION_REPLAY_BYTES


# MULTI-NODE: ``gateway:session:<id>`` is written and read by every worker.
# The old persist path issued a plain SET of a snapshot computed from a
# worker's local Session object, which may be a stale hydration of that key.
# When two workers finished out of order the older snapshot won and silently
# rolled back ``sequence`` / dropped the sibling's replay frames (classic
# last-writer-wins lost update). Snapshots now carry a monotonic ``v`` and the
# SET runs through a compare-and-set that succeeds only while the shared
# version is still the one this snapshot was based on. An unparseable peer
# value fails closed (the write is refused).
_SESSION_CAS_SCRIPT = """
local key = KEYS[1]
local expected = tonumber(ARGV[1])
local version = tonumber(ARGV[2])
local payload = ARGV[3]
local ttl = tonumber(ARGV[4])
local current = redis.call('GET', key)
local current_version = -1
if current then
    local ok, doc = pcall(cjson.decode, current)
    if not ok or type(doc) ~= 'table' then
        return 0
    end
    local stored = tonumber(doc['v'])
    if stored == nil then
        return 0
    end
    current_version = stored
end
if current_version ~= expected then
    return 0
end
redis.call('SET', key, payload)
redis.call('EXPIRE', key, ttl)
return 1
"""

# The read/evict side used to delete ``gateway:session:<id>`` unconditionally.
# That key is peer-writable: every worker that resumes or dispatches for the
# session bumps its ``v``. A worker evicting a snapshot it hydrated at version
# N could therefore DEL a successor's v>N record, destroying that worker's
# sequence and replay frames and letting any worker rehydrate stale state.
# The version token is checked INSIDE the same atomic operation as the DEL, so
# a sibling cannot advance the snapshot between the check and the delete.
# A missing key is already gone and counts as success.
_DELETE_SESSION_CAS_SCRIPT = """
local key = KEYS[1]
local expected = tonumber(ARGV[1])
local current = redis.call('GET', key)
if not current then
    return 1
end
local ok, doc = pcall(cjson.decode, current)
if not ok or type(doc) ~= 'table' then
    return 0
end
local stored = tonumber(doc['v'])
if stored == nil or stored ~= expected then
    return 0
end
redis.call('DEL', key)
return 1
"""


def decode_shared_session(raw: Any) -> Optional[Dict[str, Any]]:
    """Return a bounded session mapping, or ``None`` on any violation.

    Accepts raw JSON text/bytes from Valkey (the common case), bytes, or an
    already-decoded mapping (for clients that only expose ``get_json``). The
    raw byte ceiling is applied BEFORE ``json.loads`` can allocate for the
    text, and the decoded tree is walked with bounded depth/nodes/key and
    string widths so a small but hostile shape cannot pin hydration either.
    Never returns the caller's object: the top-level mapping is a fresh copy.
    """
    if isinstance(raw, (str, bytes, bytearray)):
        try:
            encoded = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
        except (UnicodeEncodeError, TypeError):
            return None
        if len(encoded) > MAX_SHARED_SESSION_BYTES:
            return None
        try:
            value = json.loads(encoded.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, TypeError):
            return None
    elif isinstance(raw, dict):
        value = raw
    else:
        return None
    if not isinstance(value, dict) or len(value) > MAX_SHARED_SESSION_KEYS:
        return None
    nodes = 0
    stack: List[Tuple[Any, int]] = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > MAX_SHARED_SESSION_NODES or depth > MAX_SHARED_SESSION_DEPTH:
            return None
        if isinstance(item, dict):
            if len(item) > MAX_SHARED_SESSION_KEYS:
                return None
            for key, child in item.items():
                if not isinstance(key, str) or len(key) > MAX_SHARED_SESSION_KEY_CHARS:
                    return None
                if (
                    isinstance(child, (str, bytes, bytearray))
                    and len(child) > MAX_SHARED_SESSION_STRING_CHARS
                ):
                    return None
                stack.append((child, depth + 1))
        elif isinstance(item, (list, tuple)):
            if len(item) > MAX_SHARED_SESSION_ITEMS:
                return None
            for child in item:
                if (
                    isinstance(child, (str, bytes, bytearray))
                    and len(child) > MAX_SHARED_SESSION_STRING_CHARS
                ):
                    return None
                stack.append((child, depth + 1))
        elif isinstance(item, (str, bytes, bytearray)):
            if len(item) > MAX_SHARED_SESSION_STRING_CHARS:
                return None
    return dict(value)


#: Returned in place of a payload when the shared snapshot is byte-identical
#: to the one already adjudicated for the local session (see
#: ``Session._shared_raw_digest``). Distinct from ``None`` (unreadable/absent
#: value) and from any decoded mapping.
_SHARED_SESSION_UNCHANGED = object()


def _shared_payload_digest(raw: Any) -> Optional[bytes]:
    """SHA-256 of a raw shared snapshot, or ``None`` when it cannot be hashed.

    Normalises text to its UTF-8 bytes so the digest of a value received from
    the broker equals the digest of the text this worker wrote (``_persist``
    has the serialized string in hand). ``None`` disables the reuse shortcut
    for that read; it never changes what is returned.
    """
    if isinstance(raw, str):
        try:
            encoded = raw.encode("utf-8")
        except UnicodeEncodeError:
            return None
    elif isinstance(raw, (bytes, bytearray)):
        encoded = bytes(raw)
    else:
        return None
    return hashlib.sha256(encoded).digest()


def _read_shared_session_payload(
    client: Any, key: str, expected_digest: Optional[bytes] = None
) -> Tuple[Any, Optional[bytes]]:
    """Read one shared snapshot through the bounded decoder.

    Prefer the raw GET so the byte ceiling is enforced before any JSON parse;
    fall back to ``get_json`` for minimal clients, decoding the returned value
    under the same shape bounds. Any error or violation is a cache miss.

    Returns ``(payload, digest)``. When ``expected_digest`` is supplied and
    the raw value hashes to it, the payload is ``_SHARED_SESSION_UNCHANGED``
    instead of a freshly decoded mapping: identical bytes cannot carry a
    different version or state, so the caller may keep its current copy
    without paying for ``json.loads`` and the bounded shape walk again. The
    digest is ``None`` when the client exposes no raw GET.
    """
    raw_get = getattr(client, "get", None)
    if callable(raw_get):
        try:
            raw = raw_get(key)
        except Exception:
            return None, None
        digest = _shared_payload_digest(raw)
        if (
            digest is not None
            and expected_digest is not None
            and hmac.compare_digest(digest, expected_digest)
        ):
            return _SHARED_SESSION_UNCHANGED, digest
        return decode_shared_session(raw), digest
    get_json = getattr(client, "get_json", None)
    if not callable(get_json):
        return None, None
    try:
        return decode_shared_session(get_json(key)), None
    except Exception:
        return None, None


class SessionManager:
    """Manages all gateway sessions and connections."""

    def __init__(
        self,
        heartbeat_interval_ms: int = 45000,
        session_timeout_ms: int = 60000,
        max_connections_per_user: int = 5,
        max_local_sessions: int = MAX_LOCAL_SESSIONS,
        max_session_lifetime_ms: int = MAX_SESSION_LIFETIME_MS,
        max_total_connections: int = MAX_TOTAL_CONNECTIONS,
    ):
        """
        Initialize the session manager.

        Args:
            heartbeat_interval_ms: Heartbeat interval in milliseconds
            session_timeout_ms: Session timeout for resume in milliseconds
            max_connections_per_user: Maximum concurrent connections per user
            max_local_sessions: Hard cap on locally retained resumable sessions
            max_session_lifetime_ms: Absolute ceiling on a resumable session's
                age, measured from its persisted ``created_at_epoch``
            max_total_connections: Hard ceiling on sockets tracked by this
                worker, including pre-authentication sockets
        """
        self._heartbeat_interval_ms = heartbeat_interval_ms
        self._session_timeout_ms = session_timeout_ms
        self._max_connections_per_user = max_connections_per_user
        # An operator may shorten the lifetime but never disable or extend it
        # past the hard ceiling. Corrupt config fails closed to the default.
        try:
            self._max_session_lifetime_ms = max(
                1, min(int(max_session_lifetime_ms), MAX_SESSION_LIFETIME_MS)
            )
        except (TypeError, ValueError, OverflowError):
            self._max_session_lifetime_ms = MAX_SESSION_LIFETIME_MS
        # Corrupted/negative config must not disable the cap.
        try:
            self._max_local_sessions = max(
                1, min(int(max_local_sessions), MAX_LOCAL_SESSIONS)
            )
        except (TypeError, ValueError, OverflowError):
            self._max_local_sessions = MAX_LOCAL_SESSIONS
        # Corrupt/negative config must not disable the pre-auth ceiling either.
        try:
            self._max_total_connections = max(
                1, min(int(max_total_connections), MAX_TOTAL_CONNECTIONS)
            )
        except (TypeError, ValueError, OverflowError):
            self._max_total_connections = MAX_TOTAL_CONNECTIONS

        self._connections: Dict[str, Connection] = {}
        self._sessions: Dict[str, Session] = {}
        self._user_connections: Dict[int, Set[str]] = {}
        self._lock = threading.Lock()

        # Valkey settings
        self._worker_id = "unknown"
        client = get_valkey_client()
        if client:
            self._worker_id = client.worker_id

    def _session_key(self, session_id: str) -> str:
        return f"gateway:session:{session_id}"

    def _session_to_payload(self, session: Session) -> Dict[str, Any]:
        # Never publish a snapshot whose watermark lags its own buffer: a
        # sibling hydrating it would seed its counter/ceiling under a
        # buffered frame (construction reconciles, a directly mutated
        # buffer does not).
        session._raise_sequence_to_buffered_max()
        return {
            "session_id": session.session_id,
            "user_id": session.user_id,
            # The socket that currently owns the session. A sibling resuming
            # this session needs it to MOVE that socket's counted slot (and
            # drop its registry member) instead of treating the resume as a
            # brand-new connection. Random server-side token, never a
            # credential; the reader validates its shape before use.
            "connection_id": session.connection_id,
            # Originating auth-session binding (see ``Session.auth_session_id``):
            # a sibling worker hydrating this snapshot must refuse a RESUME
            # presented under a different auth session of the same user.
            "auth_session_id": session.auth_session_id,
            "sequence": session.sequence,
            # Newest sequence lost from the replay window (see
            # ``Session.replay_floor``): a sibling must refuse the same
            # unrecoverable cursors this worker would.
            "replay_floor": session.replay_floor,
            "intents": session.intents,
            "created_at_epoch": session.created_at_epoch,
            "last_activity_epoch": session.last_activity_epoch,
            "replay_events": session.replay_events[-session.max_replay_events :],
        }

    def _persist_session(self, session: Session) -> bool:
        """Version-guarded persist of identity/replay state for siblings.

        The value is built from a local snapshot; the compare-and-set below is
        what makes publishing it safe across workers. A failed guard leaves
        the shared record untouched -- never fall back to an unconditional SET.

        Returns True when the snapshot was applied, or when there is no
        shared tier to lose a race against (single-node behaviour, matching
        ``_delete_shared_session``). Returns False when the shared record
        was NOT updated (CAS mismatch, refusal, or broker error) so the
        origin writes in ``create_session``/``resume_session`` can fail
        closed instead of identifying a socket whose shared origin
        belongs to a sibling winner. Other callers may ignore the
        result as before.
        """
        if not valkey_available():
            return True
        client = get_valkey_client()
        if not client or not hasattr(client, "set_json"):
            return True
        # Lazy imports: keep the gateway module import graph unchanged.
        from src.core.database.valkey_client.base import EnhancedJSONEncoder
        from src.core.database.valkey_client.bounded_json import encode_bounded_json

        expected = int(session.shared_version)
        version = expected + 1
        payload = self._session_to_payload(session)
        payload["v"] = version
        try:
            serialized = encode_bounded_json(
                payload, cls=EnhancedJSONEncoder, separators=(",", ":")
            )
        except (TypeError, ValueError) as exc:
            logger.debug(f"Session snapshot serialization failed: {exc}")
            return False
        if serialized is None:
            # Same fail-closed size ceiling as ``set_json``: never publish a
            # value the shared tier could not hand back under its own bounds.
            logger.debug("Refusing oversized shared session snapshot")
            return False
        key = self._session_key(session.session_id)
        ttl = max(1, int(self._session_timeout_ms / 1000))
        try:
            applied = self._cas_set_session(
                client, key, serialized, payload, ttl, expected
            )
        except Exception as exc:
            logger.debug(f"Valkey session persistence failed: {exc}")
            return False
        if not applied:
            # The shared record moved on since this snapshot was read. Never
            # fall back to an unconditional SET: that is the lost update this
            # guard exists to prevent.
            logger.debug(
                "Skipping stale gateway session persistence for %s",
                session.session_id,
            )
            return False
        session.shared_version = version
        # The shared record now holds exactly ``serialized``: remember its
        # digest so the next read of this session can skip the bounded decode
        # when no peer has written since (see ``Session._shared_raw_digest``).
        session._shared_raw_digest = _shared_payload_digest(serialized)
        return True

    @staticmethod
    def _cas_set_session(
        client: Any,
        key: str,
        serialized: str,
        payload: Dict[str, Any],
        ttl: int,
        expected: int,
    ) -> bool:
        """Atomically SET the snapshot only while its base version is current."""
        eval_lua = getattr(client, "eval_lua", None)
        if callable(eval_lua):
            result = eval_lua(
                _SESSION_CAS_SCRIPT,
                [key],
                [expected, expected + 1, serialized, ttl],
            )
            try:
                return int(cast(Any, result)) == 1
            except (TypeError, ValueError):
                return False
        # Minimal clients (single-node / test doubles) expose no script
        # surface. Best effort: refuse a visibly newer shared value, then
        # keep the historical SET. Readers still carry and honor ``v``.
        reader = getattr(client, "get_json", None)
        if callable(reader):
            try:
                current = reader(key)
            except Exception:
                return False
            if isinstance(current, dict):
                try:
                    if int(current.get("v", -1)) > expected:
                        return False
                except (TypeError, ValueError):
                    return False
        return bool(client.set_json(key, payload, ttl=ttl))

    def _delete_shared_session(
        self,
        session_id: str,
        *,
        _expected_session: Optional[Session] = None,
        _expected_version: Optional[int] = None,
    ) -> bool:
        """Drop a session's shared record only while it is still ours.

        Returns ``True`` only when the shared record is gone (or there was
        no shared tier to delete from). Callers MUST drop local ``_sessions``
        ownership only on ``True``. After a broker error the record may still
        be live in Valkey, where this worker (via ``get_session``) or a sibling
        worker could rehydrate a session already retired locally -- a
        local/broker divergence. Failing closed keeps the local entry so the
        delete can be retried by a later release.

        The record is version-guarded exactly like the write path
        (``_SESSION_CAS_SCRIPT``): a worker holding snapshot version N must
        not delete a v>N snapshot published by a sibling that resumed later.
        The comparison and DEL run in ONE atomic script, so no peer can slip a
        write between them. A mismatch (or an unreadable peer value) fails
        closed. Clients without a script surface keep the legacy unconditional
        delete for single-node/test doubles.

        When ``_expected_session`` is given (the exact snapshot object the
        caller revalidated before deciding to delete), the delete is bound
        to that object: if the local map now holds a different object under
        the id, fail closed without touching the broker, and take the CAS
        version from the expected snapshot rather than re-reading whichever
        object happens to be registered when this runs.

        Callers that revalidated under ``_lock`` should also pass
        ``_expected_version`` -- the snapshot's ``shared_version`` captured
        at that revalidation. Identity alone does not pin the version: a
        refresh landing on the SAME object between the revalidation and
        this delete bumps ``shared_version`` (and the peer record) in
        place, so re-reading it here would match the refreshed record and
        delete a live session the caller had just ruled stale. A pinned
        version mismatches the refreshed peer record and fails closed.
        """
        if not valkey_available():
            return True
        client = get_valkey_client()
        if not client:
            return True
        key = self._session_key(session_id)
        # The version this worker's local snapshot is based on. Read without
        # the lock: dict.get is atomic and callers drop local ownership only
        # after this method returns True. A locally absent session has no
        # snapshot to own (-1), so it cannot delete a versioned peer record.
        # With an expected snapshot, identity is checked against the map
        # first, so a replacement registered between the caller's
        # revalidation and this delete is never deleted on its say-so.
        current = self._sessions.get(session_id)
        if _expected_session is not None and current is not _expected_session:
            return False
        if _expected_version is not None:
            expected = _expected_version
        else:
            expected = getattr(
                _expected_session if _expected_session is not None else current,
                "shared_version",
                -1,
            )
        try:
            expected = int(expected)
        except (TypeError, ValueError):
            expected = -1
        eval_lua = getattr(client, "eval_lua", None)
        if callable(eval_lua):
            try:
                result = eval_lua(_DELETE_SESSION_CAS_SCRIPT, [key], [expected])
                applied = int(cast(Any, result)) == 1
            except Exception as exc:
                logger.debug(f"Valkey version-guarded session removal failed: {exc}")
                return False
            if not applied:
                logger.debug(
                    f"Shared session {session_id!r} belongs to another worker; "
                    "refusing to delete its snapshot"
                )
            return applied
        try:
            client.delete(key)
        except Exception as exc:
            logger.debug(f"Valkey session removal failed: {exc}")
            return False
        return True

    def _evict_sessions_if_needed(self) -> None:
        """Keep the local session map under ``_max_local_sessions``.

        Called after every insertion (new IDENTIFY or cross-worker hydration).
        First drop sessions that are past the resume timeout *and* have no
        live local connection — those can never be resumed and are pure leak.
        If that is not enough, evict the least-recently-active sessions. The
        shared record is deleted alongside each eviction so a sibling worker
        (or a later lookup here) cannot immediately rehydrate the same state
        and defeat the cap. Valkey I/O is done outside the lock.
        """
        timeout = self._session_timeout_ms / 1000

        def _still_evictable(sid: str, sess: Session, stale_target: bool) -> bool:
            # Caller must hold ``self._lock``. Mirrors the revalidation
            # ``cleanup_stale_sessions`` applies to its snapshot: selection
            # above is a hint, not a claim. A stale target refreshed by
            # record_event/resume traffic or given a live connection
            # between selection and its turn -- including while its shared
            # Valkey delete was in flight outside the lock -- must be
            # spared, and a replacement object registered under the same
            # id must never have its shared record deleted or its local
            # entry popped on the strength of the old snapshot. Cold
            # (LRU) targets are shed regardless of resumability by design,
            # so for them only identity is revalidated.
            if self._sessions.get(sid) is not sess:
                return False
            if not stale_target:
                return True
            return sess.connection_id not in self._connections and (
                time.monotonic() - sess.last_activity > timeout
                or (
                    bool(sess.last_activity_epoch)
                    and time.time() - sess.last_activity_epoch > timeout
                )
            )

        with self._lock:
            if len(self._sessions) <= self._max_local_sessions:
                return
            now_mono = time.monotonic()
            now_epoch = time.time()
            stale = [
                sid
                for sid, sess in self._sessions.items()
                if sess.connection_id not in self._connections
                and (
                    now_mono - sess.last_activity > timeout
                    or (
                        sess.last_activity_epoch
                        and now_epoch - sess.last_activity_epoch > timeout
                    )
                )
            ]
            # Select targets but do NOT drop local ownership yet: the
            # authoritative shared record must be deleted first (fail closed).
            targets = []
            for sid in stale:
                if len(self._sessions) - len(targets) <= self._max_local_sessions:
                    break
                sess = self._sessions.get(sid)
                if sess is not None:
                    targets.append((sid, sess, True))
            # Still over the cap: shed the coldest sessions regardless of
            # resumability. Bounded memory wins over an unlikely late RESUME.
            chosen = {sid for sid, _, _ in targets}
            while len(self._sessions) - len(targets) > self._max_local_sessions:
                cold = [sid for sid in self._sessions if sid not in chosen]
                if not cold:
                    break
                victim = min(cold, key=lambda sid: self._sessions[sid].last_activity)
                targets.append((victim, self._sessions[victim], False))
                chosen.add(victim)
        # Re-validate each target at its turn, before the shared delete
        # AND again before the local pop (a refresh/resume can also land
        # while the delete itself is in flight): a stale target that is
        # no longer idle/connectionless, or whose id now maps to a
        # different session object, is spared entirely. The authoritative
        # shared delete stays outside the lock (fail closed).
        dropped = []
        for sid, sess, stale_target in targets:
            with self._lock:
                if not _still_evictable(sid, sess, stale_target):
                    continue
                # Pin the CAS version at revalidation: a refresh+persist on
                # this same object before the delete below must mismatch,
                # not be re-read as the expected version.
                expected_version = sess.shared_version
            if not self._delete_shared_session(
                sid, _expected_session=sess, _expected_version=expected_version
            ):
                continue
            dropped.append((sid, sess, stale_target))
        evicted = 0
        if dropped:
            with self._lock:
                for sid, sess, stale_target in dropped:
                    if not _still_evictable(sid, sess, stale_target):
                        continue
                    self._sessions.pop(sid, None)
                    evicted += 1
        if evicted:
            logger.warning(
                f"Session map at cap ({self._max_local_sessions}); evicted "
                f"{evicted} stale/idle sessions"
            )

    def _session_creation_valid(
        self, created_at_epoch: object, *, now: Optional[float] = None
    ) -> bool:
        """Revalidate a persisted session creation time before allowing RESUME.

        ``created_at_epoch`` is persisted verbatim and restored from Valkey, so
        it is untrusted: it may be missing, corrupt, absurdly future-dated, or
        simply older than the maximum session lifetime. The inactivity check
        on ``last_activity_epoch`` cannot catch the last case because activity
        is refreshed on every resume/dispatch. Fail closed on all of them so a
        session minted under a stale authorization state cannot be revived.
        """
        if isinstance(created_at_epoch, bool) or not isinstance(
            created_at_epoch, (int, float)
        ):
            return False
        value = float(created_at_epoch)
        if not math.isfinite(value):
            return False
        current = time.time() if now is None else now
        age_ms = (current - value) * 1000.0
        if age_ms > self._max_session_lifetime_ms:
            return False
        if age_ms < -MAX_SESSION_CREATION_SKEW_MS:
            return False
        return True

    def _read_shared_session(
        self, session_id: str, expected_digest: Optional[bytes] = None
    ) -> Tuple[Any, Optional[bytes]]:
        """Read this session's bounded shared snapshot.

        Returns ``(payload, digest)``: ``payload`` is the decoded mapping,
        ``None`` when absent/unreadable, or ``_SHARED_SESSION_UNCHANGED`` when
        ``expected_digest`` matches the raw value (no decode was needed).
        """
        if not valkey_available():
            return None, None
        client = get_valkey_client()
        if not client:
            return None, None
        return _read_shared_session_payload(
            client, self._session_key(session_id), expected_digest
        )

    def _load_shared_session(self, session_id: str) -> Optional[Session]:
        """Hydrate a session created by another worker, if it is still valid."""
        payload, digest = self._read_shared_session(session_id)
        if payload is None or payload is _SHARED_SESSION_UNCHANGED:
            return None
        session = self._decode_shared_session(session_id, payload)
        if session is not None:
            # Remember which shared bytes this object was adjudicated from so
            # a repeat read in the same RESUME can skip the decode when no
            # peer has written since (see ``Session._shared_raw_digest``).
            session._shared_raw_digest = digest
        return session

    def _decode_shared_session(
        self, session_id: str, payload: Dict[str, Any]
    ) -> Optional[Session]:
        """Validate one bounded shared snapshot into a ``Session`` (or None)."""
        try:
            # The payload must belong to the key it was read from. Otherwise a
            # stale/mis-keyed record could be resumed under a different id.
            stored_id = payload.get("session_id")
            if not isinstance(stored_id, str) or stored_id != session_id:
                return None
            # ``user_id`` is peer-written: require the plain int the
            # legitimate writer emits. ``int()`` coercion would truncate a
            # float (42.9 -> 42), accept a string, or turn True into
            # user 1 -- hydrating an identity the snapshot never named.
            raw_user_id = payload.get("user_id")
            if isinstance(raw_user_id, bool) or not isinstance(raw_user_id, int):
                return None
            user_id = raw_user_id
            if user_id <= 0:
                return None
            # The owning connection id is peer-written and optional (legacy
            # snapshots predate it). A present but malformed value is corrupt:
            # fail closed rather than resume with a bogus owner.
            raw_connection_id = payload.get("connection_id")
            connection_id: Optional[str] = None
            if raw_connection_id is not None:
                if (
                    not isinstance(raw_connection_id, str)
                    or not 1 <= len(raw_connection_id) <= MAX_SHARED_CONNECTION_ID_CHARS
                ):
                    logger.debug(
                        f"Rejecting shared gateway session {session_id}: "
                        f"invalid connection id"
                    )
                    return None
                connection_id = raw_connection_id
            # The originating auth-session binding is peer-written and
            # optional (legacy snapshots predate it, bot sessions carry
            # ``None``). Accept the production int snowflake (and the
            # string form test doubles use); anything else is corrupt:
            # fail closed rather than hydrate a session under a bogus
            # binding that a later RESUME check could be tricked by.
            raw_auth_session_id = payload.get("auth_session_id")
            auth_session_id: Any = None
            if raw_auth_session_id is not None:
                if isinstance(raw_auth_session_id, bool) or not isinstance(
                    raw_auth_session_id, (int, str)
                ):
                    logger.debug(
                        f"Rejecting shared gateway session {session_id}: "
                        f"invalid auth session id"
                    )
                    return None
                if isinstance(raw_auth_session_id, str) and not (
                    1 <= len(raw_auth_session_id) <= 128
                ):
                    logger.debug(
                        f"Rejecting shared gateway session {session_id}: "
                        f"invalid auth session id"
                    )
                    return None
                if isinstance(raw_auth_session_id, int) and raw_auth_session_id <= 0:
                    logger.debug(
                        f"Rejecting shared gateway session {session_id}: "
                        f"invalid auth session id"
                    )
                    return None
                auth_session_id = raw_auth_session_id
            # Fail closed on an invalid intent mask instead of applying it to
            # the resumed connection (which would silently blackhole events).
            raw_intents = payload.get("intents", 0)
            intents = int(raw_intents) if validate_intents(raw_intents) else 0
            # Readers honor the version: carry it into the hydrated session so
            # its next write compares against exactly what it read, and refuse
            # a value older than one this worker already holds for the id.
            raw_version = payload.get("v", -1)
            if isinstance(raw_version, bool) or not isinstance(raw_version, int):
                return None
            local = self._sessions.get(session_id)
            if local is not None and raw_version < getattr(local, "shared_version", -1):
                return None
            # A persisted creation time is untrusted. Reject sessions with no
            # valid creation timestamp or ones past the absolute lifetime,
            # even when ``last_activity_epoch`` is still fresh (it is refreshed
            # on every resume/dispatch and cannot bound a session's age).
            created_epoch = payload.get("created_at_epoch", 0)
            if not self._session_creation_valid(created_epoch):
                logger.debug(
                    f"Rejecting shared gateway session {session_id}: "
                    f"invalid or expired creation time"
                )
                return None
            # Re-adjudicate the version guard after the creation check: a
            # refresh+persist landing on the local snapshot during that
            # check may have advanced it past this payload (or installed a
            # newer replacement). Returning this stale decode would let
            # the hydration/merge path install it over the newer local
            # object, so fail closed and let a later fetch re-decide.
            current_local = self._sessions.get(session_id)
            if current_local is not None and raw_version < getattr(
                current_local, "shared_version", -1
            ):
                return None
            # ``last_activity_epoch`` is peer-written too. ``float()``
            # coercion accepted numeric strings, and NaN/Infinity passed
            # the inactivity check below (``now - nan > timeout`` and
            # ``now - inf > timeout`` are both False), booking an
            # indefinitely resumable session. Require the finite numeric
            # type the legitimate writer emits, like the creation-time
            # guard above.
            raw_last_epoch = payload.get("last_activity_epoch", 0)
            if isinstance(raw_last_epoch, bool) or not isinstance(
                raw_last_epoch, (int, float)
            ):
                return None
            last_epoch = float(raw_last_epoch)
            if not math.isfinite(last_epoch):
                return None
            now = time.time()
            # A far-future finite stamp is the twin of the NaN/Infinity case
            # above: ``now - last_epoch`` stays negative, so the inactivity
            # check never fires and the snapshot is booked resumable until
            # the absolute lifetime cap. The stamp is written by whichever
            # worker refreshed activity last, so tolerate the same bounded
            # cross-worker clock skew the creation-time check tolerates and
            # fail closed on anything beyond it.
            if last_epoch - now > MAX_SESSION_CREATION_SKEW_MS / 1000:
                return None
            if now - last_epoch > self._session_timeout_ms / 1000:
                return None
            # ``Session.__post_init__`` enforces the count, per-event byte and
            # total-byte limits on ``replay_events`` here: this is the only
            # path where events were not written through ``add_replay_event``.
            # The persisted sequence is peer-written: require the plain
            # non-negative int the legitimate writer emits. ``int()``
            # coercion truncated floats and accepted strings/bools,
            # moving the replay high-water mark to a value no frame
            # ever carried.
            raw_sequence = payload.get("sequence", 0)
            if type(raw_sequence) is not int or raw_sequence < 0:
                return None
            # Optional (legacy snapshots predate it) but peer-written: a
            # malformed floor must not install a bogus loss watermark, so
            # fail closed exactly like the sequence above.
            raw_floor = payload.get("replay_floor", 0)
            if type(raw_floor) is not int or raw_floor < 0:
                return None
            session = Session(
                session_id=stored_id,
                user_id=user_id,
                sequence=raw_sequence,
                replay_floor=raw_floor,
                intents=intents,
                created_at_epoch=float(created_epoch),
                last_activity_epoch=last_epoch,
                connection_id=connection_id,
                replay_events=payload.get("replay_events") or [],
                shared_version=raw_version,
                auth_session_id=auth_session_id,
            )
            # The persisted ``sequence`` and replay buffer are peer-written
            # fields of one snapshot; a lagging/corrupt ``sequence`` below
            # the newest buffered frame would seed the resuming socket's
            # counter under that frame, reissuing its ``s`` on the next live
            # dispatch and anchoring merge dedupe to a watermark the buffer
            # already passed. Never move the high-water mark backwards:
            # raise it to the newest kept frame's sequence.
            # Plain-int only: a subclass buffered ``s`` must not reinstall
            # here the mark construction just healed away.
            buffered_max = max(
                (
                    event["s"]
                    for event in session.replay_events
                    if type(event.get("s")) is int
                ),
                default=0,
            )
            if buffered_max > session.sequence:
                session.sequence = buffered_max
            # Hydration must not refresh activity: merely probing a session
            # must not extend its resume TTL. Activity is refreshed only after
            # a successful resume or event dispatch.
            session.last_activity = time.monotonic()
            return session
        except (KeyError, TypeError, ValueError, OverflowError) as exc:
            logger.debug(f"Invalid shared gateway session {session_id}: {exc}")
            return None
        except Exception as exc:
            logger.debug(f"Valkey session hydration failed: {exc}")
            return None

    def _refresh_local_session(self, session: Session) -> Optional[Session]:
        """Return the freshest usable state for a locally cached session.

        A gateway session outlives its socket, so a worker keeps its local
        copy after the client RESUMEs on a sibling. ``get_session`` used to
        return that copy unconditionally, even when the shared
        ``gateway:session:<id>`` record had advanced: RESUME replayed the
        stale buffer, moved ``sequence`` from a stale baseline (dropping the
        sibling's frames) and its persist could never win the version
        compare-and-set again. Conversely a locally fresh copy outlived an
        expired shared record, and a locally timed-out copy hid a live one.

        Only RESUME calls this (the dispatch fast path stays local). Returns
        the local session when it is current, a merged newer snapshot when
        the shared record advanced, or ``None`` when the shared record exists
        but is unusable (expired/corrupt) -- fail closed instead of reviving
        the stale copy.
        """
        payload, digest = self._read_shared_session(
            session.session_id, expected_digest=session._shared_raw_digest
        )
        if payload is _SHARED_SESSION_UNCHANGED:
            # Byte-identical to the snapshot this object was already
            # adjudicated from: same version, same state. The GET still
            # happened (the freshness barrier before a RESUME mutation stays
            # intact); only the duplicate bounded decode is skipped.
            return session
        if payload is None:
            # No shared record (single-node mode, broker error, or TTL gone):
            # keep the existing local-only behaviour.
            return session
        raw_version = payload.get("v", -1)
        if isinstance(raw_version, bool) or not isinstance(raw_version, int):
            # Legacy/corrupt peer value: keep local behaviour; the write path
            # already refuses to publish over it.
            return session
        if raw_version <= session.shared_version:
            # This worker holds the same or a newer (unpublished) snapshot.
            return session
        shared = self._decode_shared_session(session.session_id, payload)
        if shared is None:
            return None
        # The bytes this snapshot was decoded from, kept so the next read in
        # this request can skip an unchanged decode (see
        # ``Session._shared_raw_digest``). Set before the merge installs it.
        shared._shared_raw_digest = digest
        return self._merge_shared_session(session, shared)

    def _merge_shared_session(self, local: Session, shared: Session) -> Session:
        """Merge a newer shared snapshot over a stale local copy.

        The shared snapshot is authoritative for the persisted window.
        Frames this worker recorded on top of it (above the shared
        high-water mark) are appended so a locally sent event is not lost
        from the replay buffer; sequence numbers are monotonic per session,
        so frames at or below the watermark are already represented there.
        """
        # Heal a malformed shared mark first: the ``max`` folds below must
        # never compare against (or install) a bool/float/str watermark
        # carried by a directly constructed/assigned copy.
        shared._raise_sequence_to_buffered_max()
        # Dedupe against the sequences actually present in the shared
        # buffer, not only its ``sequence`` watermark: a snapshot whose
        # watermark lags its buffer (peer-written fields of one record)
        # would otherwise re-append a local copy of a frame the shared
        # buffer already carries, and RESUME would replay that ``s``
        # twice. The watermark still gates frames the buffer evicted.
        existing_sequences = {
            event["s"]
            for event in shared.replay_events
            if isinstance(event, dict) and type(event.get("s")) is int
        }
        base_sequence = max(shared.sequence, max(existing_sequences, default=0))
        for event in local.replay_events:
            if not isinstance(event, dict):
                continue
            event_sequence = event.get("s")
            if (
                type(event_sequence) is int
                and event_sequence > base_sequence
                and event_sequence not in existing_sequences
            ):
                shared.add_replay_event(event)
                existing_sequences.add(event_sequence)
        # Fold the local mark only when it is the plain int every consumer
        # requires; a malformed local mark heals from the merged buffer
        # below instead of being installed on the shared snapshot (where
        # the bare ``max`` raised ``TypeError`` for a string mark, or
        # published a bool/float mark a peer decode would reject).
        local_sequence = local.sequence
        if type(local_sequence) is int:
            shared.sequence = max(shared.sequence, local_sequence)
        # The floor is a loss watermark, not a freshness mark: taking the max
        # keeps a cursor refused when *either* copy already evicted frames
        # below it. A stale shared record with a lower floor must not make
        # frames this worker lost look replayable again.
        local_floor = local.replay_floor
        if type(local_floor) is int and local_floor > shared.replay_floor:
            shared.replay_floor = local_floor
        # The appended frames above already raised the mark, but frames the
        # shared buffer already carried (folded into ``base_sequence`` as
        # the dedupe gate) were never folded into the final watermark: a
        # shared copy whose buffer runs ahead of its sequence merged here
        # persisted a mark below its own newest frame.
        shared._raise_sequence_to_buffered_max()
        # Keep the local socket link only while that socket is still live
        # HERE: RESUME still has to move/close it. A stale local id must not
        # overwrite the fresher owner recorded by a sibling's resume -- that
        # would make the next resume chase a dead connection and leave the
        # sibling's counted slot behind.
        if local.connection_id and local.connection_id in self._connections:
            shared.connection_id = local.connection_id
        # A legacy shared snapshot may carry no auth binding while this
        # worker's local copy (created here at IDENTIFY) does; keep the
        # local binding rather than silently unbinding the session.
        if shared.auth_session_id is None and local.auth_session_id is not None:
            shared.auth_session_id = local.auth_session_id
        shared.last_activity = max(shared.last_activity, local.last_activity)
        shared.last_activity_epoch = max(
            shared.last_activity_epoch, local.last_activity_epoch
        )
        with self._lock:
            current = self._sessions.get(shared.session_id)
            if current is not None:
                current_version = getattr(current, "shared_version", None)
                # Re-adjudicate at install time: a refresh+persist can land on
                # the local object while the merge above folds frames (unbounded
                # replay work). Spare that newer local object instead of replacing
                # it with the stale merged snapshot; a later fetch re-decides
                # against the advanced shared record.
                if (
                    type(current_version) is int
                    and current_version > shared.shared_version
                ):
                    return current
            self._sessions[shared.session_id] = shared
        return shared

    def _bound_connection_registry(
        self, client: Any, user_id: int, reserve: int = 1
    ) -> None:
        """Evict stale leases and hard-cap the shared connection registry.

        ``gateway:connections:<uid>`` is written by every worker that registers
        a socket for ``user_id``. Each add refreshes the 24h safety TTL and the
        bounded ghost prune runs only on a count, so a large fan-out (or a peer
        writing the key directly) can grow the SET far past any one worker's
        local ceiling. Prune stale leases from a bounded prefix of members, then
        drop surplus live members so the key stays at or below
        ``MAX_GLOBAL_CONNECTIONS_PER_USER`` with room for the incoming socket.
        Best effort: a broker error leaves the key untouched.
        """
        key = connection_registry_key(user_id)
        try:
            # Read the shared SET with the same bounded SSCAN as the count
            # path: a peer running older code (or writing the key directly)
            # can leave it far past our hard cap, and materialising it whole
            # here would defeat the bound this prune exists to enforce.
            members, _complete = _bounded_registry_members(client, key)
            if not members:
                return
            # Reuse the bounded read-side prune: it inspects at most
            # MAX_CONNECTION_ORPHANS_PER_CHECK leases and leaves members past
            # that cap untouched for a later pass.
            kept = self._valkey_prune_orphan_connections(user_id, members)
            room = max(0, MAX_GLOBAL_CONNECTIONS_PER_USER - reserve)
            if len(kept) > room:
                drop = kept[: len(kept) - room]
                for start in range(0, len(drop), _CONNECTION_REGISTRY_SREM_CHUNK):
                    client.srem(
                        key,
                        *drop[start : start + _CONNECTION_REGISTRY_SREM_CHUNK],
                    )
        except Exception as e:
            logger.debug(f"Could not bound connection registry for user {user_id}: {e}")

    def _valkey_register_connection(self, user_id: int, connection_id: str) -> None:
        """Register a connection in Valkey for global tracking."""
        if not valkey_available():
            return

        client = get_valkey_client()
        if not client:
            return

        try:
            # 1. Increment global connection count, and refresh its safety
            # TTL on EVERY registration (see TOTAL_CONNECTIONS_STATS_TTL_S):
            # a worker that dies without unregistering must not leak its
            # increment for the lifetime of the broker.
            client.incr(TOTAL_CONNECTIONS_COUNTER_KEY)
            client.expire(TOTAL_CONNECTIONS_COUNTER_KEY, TOTAL_CONNECTIONS_STATS_TTL_S)

            # Bound the SHARED registry before adding: a fan-out across workers
            # otherwise grows this key without limit between counts (each add
            # pushes out the 24h TTL). Prune stale leases and drop surplus
            # members so one large registration burst cannot bloat every node.
            self._bound_connection_registry(client, user_id)

            # 2. Register worker location for this connection plus a bounded
            #    lease BEFORE publishing the registry member. HEARTBEAT
            #    handling refreshes the lease; a crashed worker stops doing so
            #    and its ghost member is pruned from the global set by the
            #    next sibling-worker count.
            #    Ordering matters: a sibling's count/prune inspects
            #    ``gateway:connections:<uid>`` members against this info hash.
            #    Publishing the member first exposed a window where a live
            #    connection had no lease yet, so the sibling SREM'd it as an
            #    orphan -- permanently, since only registration (never a
            #    heartbeat) re-adds the member. The lease is therefore written
            #    and given its TTL first; a crash in between leaves only an
            #    unreferenced hash that expires on its own.
            info_key = connection_info_key(connection_id)
            client.hset(info_key, "worker", self._worker_id)
            client.hset(info_key, "user_id", str(user_id))
            client.hset(
                info_key,
                "expires_at",
                str(_connection_lease_deadline_ms(client, info_key, _now_ms())),
            )
            client.expire(info_key, 3600)  # 1h safety TTL

            # 3. Add to user's global connection set
            client.sadd(
                connection_registry_key(user_id), f"{self._worker_id}:{connection_id}"
            )
            client.expire(connection_registry_key(user_id), 86400)  # 24h safety TTL
        except Exception as e:
            logger.debug(f"Valkey session registration failed: {e}")

    def _valkey_unregister_connection(self, user_id: int, connection_id: str) -> bool:
        """Unregister a connection from Valkey in one atomic script.

        Returns ``True`` only when the authoritative shared records are gone (or
        there was no shared tier to touch). Callers MUST drop local ``_connections``
        / ``_user_connections`` ownership only on ``True``. A broker error leaves
        ``conn:<id>:info`` and the user's global registry member live, where this
        worker or a sibling could rehydrate/count an already-released socket.
        Failing closed keeps local ownership so the unregister can be retried.

        The three related shared keys used to be written in three separate
        round trips, so a failure after the first exposed a partial teardown to
        sibling workers. They are now mutated by a single Lua script: a script
        error rolls every key back, and the fail-closed ``False`` return keeps
        local ownership for a retry.
        """
        if not valkey_available():
            return True

        client = get_valkey_client()
        if not client:
            return True

        eval_lua = getattr(client, "eval_lua", None)
        if not callable(eval_lua):
            # A minimal client without scripting cannot guarantee an atomic
            # teardown. Fail closed: refuse to claim a release that would have
            # to leave a partial shared state behind.
            logger.debug("Valkey client lacks eval_lua; refusing unregister")
            return False

        try:
            result = eval_lua(
                _UNREGISTER_CONNECTION_LUA,
                [
                    connection_info_key(connection_id),
                    TOTAL_CONNECTIONS_COUNTER_KEY,
                    connection_registry_key(user_id),
                ],
                [f"{self._worker_id}:{connection_id}", self._worker_id],
            )
        except Exception as e:
            logger.debug(f"Valkey session unregistration failed: {e}")
            return False
        # Fail closed on a token mismatch (or an unreadable result): the shared
        # lease belongs to another worker now, so this teardown must not claim
        # success and drop local ownership.
        try:
            applied = int(cast(Any, result)) == 1
        except (TypeError, ValueError):
            applied = False
        if not applied:
            logger.debug(
                "Valkey connection unregister skipped: connection "
                f"{connection_id!r} is not owned by this worker"
            )
            return False
        return True

    def _valkey_refresh_connection_lease(
        self, user_id: int, connection_id: str
    ) -> None:
        """Refresh the bounded lease of a connection this worker still owns.

        Called from the gateway HEARTBEAT path. Without this a healthy,
        long-lived socket would look like a crashed worker's ghost and be
        pruned from the cross-worker registry. The refresh is owner-guarded:
        ``conn:<id>:info.worker`` is the lease token, so a stale worker whose
        connection was re-claimed by a peer cannot extend that peer's lease.
        A missing or mismatched token fails closed (no refresh).
        """
        if not valkey_available():
            return
        client = get_valkey_client()
        if not client:
            return
        try:
            info_key = connection_info_key(connection_id)
            now = _now_ms()
            ttl_ms = CONNECTION_LEASE_TTL_S * 1000
            # Due check first: heartbeats arrive far more often than the
            # lease window, so most frames find the stored deadline more
            # than half a TTL away. Those frames need no write at all --
            # only the deadline read below -- instead of an unconditional
            # HSET+EXPIRE rewrite of a deadline siblings cannot act on yet.
            # A missing/unreadable/out-of-range deadline cannot prove
            # freshness, so it is treated as due and falls through to the
            # owner guard (the script likewise refuses to preserve an
            # out-of-range stamp).
            existing_deadline: Optional[int] = None
            try:
                existing_deadline = _bounded_lease_deadline_ms(
                    client.hget(info_key, "expires_at"), now
                )
            except Exception:
                existing_deadline = None
            if existing_deadline is not None and existing_deadline - now > ttl_ms // 2:
                return
            # Extend-only, as in ``_connection_lease_deadline_ms``: reuse the
            # deadline already read for the due check and never rewrite a
            # lagging worker's shorter candidate over the shared high-water
            # stamp. The script re-reads the stored stamp atomically, so a
            # sibling refresh landing after our due-check read still wins.
            deadline = now + ttl_ms
            if existing_deadline is not None and existing_deadline > deadline:
                deadline = existing_deadline
            # Owner guard, atomic: ``conn:<id>:info.worker`` is the lease
            # token and changes when a cross-worker RESUME/re-registration
            # hands the connection to a peer. Checking it with a separate
            # HGET and only then HSET+EXPIRE (the old sequence) let a peer
            # RESUME landing between the check and the write have its lease
            # extended by this stale worker. The Lua script compares the
            # token and writes in one round trip -- a missing/mismatched
            # token mutates nothing (fail closed), and a script error
            # propagates to the outer handler without any fallback write.
            eval_lua = getattr(client, "eval_lua", None)
            if callable(eval_lua):
                result = eval_lua(
                    _REFRESH_CONNECTION_LEASE_LUA,
                    [info_key],
                    [
                        self._worker_id,
                        str(deadline),
                        3600,
                        str(now + CONNECTION_LEASE_MAX_AHEAD_MS),
                    ],
                )
                try:
                    applied = int(cast(Any, result)) == 1
                except (TypeError, ValueError):
                    applied = False
                if not applied:
                    logger.debug(
                        "Valkey connection lease refresh skipped: connection "
                        f"{connection_id!r} is not owned by this worker"
                    )
                return
            # Clients without a script surface (test doubles / minimal
            # clients) keep the legacy guarded HGET -> HSET -> EXPIRE path.
            owner = client.hget(info_key, "worker")
            if isinstance(owner, bytes):
                owner = owner.decode("utf-8", "replace")
            if not owner or str(owner) != self._worker_id:
                logger.debug(
                    "Valkey connection lease refresh skipped: connection "
                    f"{connection_id!r} is not owned by this worker"
                )
                return
            client.hset(info_key, "expires_at", str(deadline))
            client.expire(info_key, 3600)
        except Exception as e:
            logger.debug(f"Valkey connection lease refresh failed: {e}")

    def _valkey_prune_orphan_connections(
        self, user_id: int, members: Set[Any]
    ) -> List[Any]:
        """Drop global connection members whose bounded lease has expired.

        Each member is ``<worker_id>:<connection_id>`` and carries its lease
        deadline in ``conn:<connection_id>:info``. A worker that crashes
        without running clear_all_global_sessions() stops refreshing leases,
        so sibling workers SREM its ghosts instead of counting them as live
        connections (which suppresses the offline transition and renders a
        phantom online user). Inspection is bounded to
        MAX_CONNECTION_ORPHANS_PER_CHECK members per call; uninspected
        members are kept untouched.
        """
        if not valkey_available():
            return list(members)
        client = get_valkey_client()
        if not client:
            return list(members)

        now = _now_ms()
        ordered = list(members)
        limit = min(len(ordered), MAX_CONNECTION_ORPHANS_PER_CHECK)
        kept: List[Any] = []
        for raw in ordered[:limit]:
            member = str(raw)
            worker, sep, conn_id = member.partition(":")
            orphan = True
            if sep and conn_id:
                try:
                    info = cast(
                        Dict[Any, Any], client.hgetall(connection_info_key(conn_id))
                    )
                    # Clients differ on whether hash keys are bytes or str.
                    raw_expiry = info.get("expires_at") or info.get(b"expires_at")
                    raw_owner = info.get("worker") or info.get(b"worker")
                    expires_at = _bounded_lease_deadline_ms(raw_expiry, now)
                    if expires_at is not None:
                        # A member must still be owned by the worker named in
                        # its key; a mismatch is a stale resume/registry entry.
                        owner_ok = raw_owner is None or str(raw_owner) == worker
                        if owner_ok:
                            orphan = False
                except Exception as e:
                    logger.debug(f"Valkey orphan connection check failed: {e}")
                    # Fail closed: an unreadable lease is not proof of life.
                    orphan = True
            if orphan:
                try:
                    client.srem(connection_registry_key(user_id), member)
                except Exception as e:
                    logger.debug(f"Valkey orphan connection prune failed: {e}")
            else:
                kept.append(raw)
        kept.extend(ordered[limit:])
        return kept

    @property
    def worker_id(self) -> str:
        """The unique identity of this worker instance."""
        return self._worker_id

    @property
    def heartbeat_interval_ms(self) -> int:
        """Get the heartbeat interval."""
        return self._heartbeat_interval_ms

    def generate_connection_id(self) -> str:
        """Generate a unique connection ID."""
        return secrets.token_hex(16)

    def generate_session_id(self) -> str:
        """Generate a unique session ID."""
        return secrets.token_hex(16)

    def add_connection(self, connection: Connection) -> None:
        """
        Add a new connection.

        Args:
            connection: Connection to add

        Raises:
            ConnectionCapacityExceeded: the worker is at its hard ceiling.
                The public endpoint must close the socket without keeping any
                registry entry, task or queue for the refused connection.
        """
        user_id = connection.user_id
        conn_id = connection.connection_id
        with self._lock:
            # Re-registration of a socket we already track is idempotent and
            # must not consume a second slot. A genuinely new socket past the
            # ceiling is refused: this registry includes pre-auth sockets, so
            # the per-user cap cannot bound an anonymous connection flood.
            if conn_id not in self._connections:
                if len(self._connections) >= self._max_total_connections:
                    raise ConnectionCapacityExceeded(
                        "gateway worker connection capacity reached"
                    )
                self._connections[conn_id] = connection
        # Valkey I/O outside lock to avoid blocking all connection operations
        if user_id:
            self._valkey_register_connection(user_id, conn_id)

    def remove_connection(self, connection_id: str) -> Optional[Connection]:
        """
        Remove a connection.

        Args:
            connection_id: Connection ID to remove

        Returns:
            Removed connection or None
        """
        with self._lock:
            connection = self._connections.get(connection_id)
            user_id = connection.user_id if connection else None

        # The authoritative cross-worker teardown runs BEFORE local ownership
        # is dropped. ``_valkey_unregister_connection`` returns False on a
        # broker error; dropping the local maps then would leave Valkey holding
        # a live conn record/count for a socket this worker reported as gone,
        # letting a sibling rehydrate it. Keep the local entry on failure so a
        # later release can retry (fail closed).
        unregistered = True
        if user_id and connection:
            unregistered = self._valkey_unregister_connection(user_id, connection_id)
        if not unregistered:
            return None

        with self._lock:
            self._connections.pop(connection_id, None)
            if user_id:
                user_conns = self._user_connections.get(user_id, set())
                user_conns.discard(connection_id)
                if not user_conns:
                    self._user_connections.pop(user_id, None)
        return connection

    def get_connection(self, connection_id: str) -> Optional[Connection]:
        """Get a connection by ID."""
        return self._connections.get(connection_id)

    def get_user_connections(self, user_id: int) -> List[Connection]:
        """Get all connections for a user."""
        with self._lock:
            conn_ids = self._user_connections.get(user_id, set())
            return [
                self._connections[cid] for cid in conn_ids if cid in self._connections
            ]

    def get_user_connection_count(self, user_id: int) -> int:
        """Get the number of connections for a user (local and global)."""
        # 1. Start with local count
        with self._lock:
            local_count = len(self._user_connections.get(user_id, set()))

        # 2. Add global count if available
        if valkey_available():
            client = get_valkey_client()
            if client:
                try:
                    global_conns, complete = _bounded_registry_members(
                        client, connection_registry_key(user_id)
                    )
                    if not complete:
                        # Fail closed: a truncated/failed read cannot prove the
                        # user is under the cap. Report the cap so
                        # can_user_connect denies and offline detection keeps
                        # the user online until a complete view is available.
                        return max(1, self._max_connections_per_user)
                    # A crashed worker never runs clear_all_global_sessions(),
                    # so its members would keep the user "connected" on every
                    # sibling node (and suppress the offline transition). Drop
                    # expired-lease ghosts before applying the cap check.
                    live_conns = self._valkey_prune_orphan_connections(
                        user_id, global_conns
                    )
                    return len(live_conns)
                except Exception as count_error:
                    # Fall back to the in-memory connection count below.
                    logger.debug(f"global connection count failed: {count_error}")

        return local_count

    def can_user_connect(self, user_id: int) -> bool:
        """Check if user can create a new connection (globally)."""
        return self.get_user_connection_count(user_id) < self._max_connections_per_user

    def create_session(
        self,
        connection: Connection,
        user_id: int,
        intents: int,
        auth_session_id: Any = _UNSET_AUTH_SESSION,
    ) -> Optional[Session]:
        """
        Create a new session for a connection.

        Args:
            connection: Connection to create session for
            user_id: User ID
            intents: Gateway intents
            auth_session_id: Verified auth-session binding snapshot for
                this attempt (see ``can_resume_session``). When supplied
                (the IDENTIFY handler always does), the gateway session
                is tied to the originating login from this verdict, not
                to whatever value happens to be live on the connection
                when this runs -- a concurrent winner that bound only
                its auth session during the cap check must not be
                recorded as this session's origin. The sentinel default
                preserves the legacy read-the-connection behaviour for
                direct/internal callers that have no verdict snapshot.

        Returns:
            Created session
        """
        session_id = self.generate_session_id()
        session = Session(
            session_id=session_id,
            user_id=user_id,
            intents=intents,
            connection_id=connection.connection_id,
            # IDENTIFY verified the token before calling this, so the
            # gateway session is tied to the originating login from
            # birth. RESUME later refuses presenters bound to a
            # different auth session.
            auth_session_id=(
                getattr(connection, "auth_session_id", None)
                if auth_session_id is _UNSET_AUTH_SESSION
                else auth_session_id
            ),
        )

        with self._lock:
            self._sessions[session_id] = session
            user_conns = self._user_connections.setdefault(user_id, set())
            user_conns.add(connection.connection_id)

        # Publish the birth origin through the CAS before registering,
        # binding or identifying this socket (mirrors the resume heal):
        # a lost CAS means the shared record for this id already belongs
        # to a sibling session under a different origin, and identifying
        # here would hand this socket a session id whose authoritative
        # record is not ours. No shared tier still reports success.
        if not self._persist_session(session):
            with self._lock:
                if self._sessions.get(session_id) is session:
                    self._sessions.pop(session_id, None)
                user_conns = self._user_connections.get(user_id)
                if user_conns is not None:
                    user_conns.discard(connection.connection_id)
            return None

        # Register in Valkey since we now know the user_id
        self._valkey_register_connection(user_id, connection.connection_id)
        # Sessions outlive their socket for RESUME; nothing removes them in
        # production, so enforce the hard cap on every insertion.
        self._evict_sessions_if_needed()

        if auth_session_id is not _UNSET_AUTH_SESSION:
            # The socket's own binding must record this attempt's verdict,
            # not a late rebind: single-session revoke matches on it.
            connection.auth_session_id = auth_session_id
        connection.set_identified(user_id, session_id, intents)
        return session

    def get_session(
        self, session_id: str, *, refresh: bool = False
    ) -> Optional[Session]:
        """Get a local or cross-worker session by ID.

        ``refresh`` is reserved for RESUME: a worker keeps a session after
        its socket moves to a sibling, so the local copy can be older than
        the shared snapshot. The hot dispatch path keeps the local fast path.
        """
        session = self._sessions.get(session_id)
        if session is not None:
            if not refresh:
                return session
            return self._refresh_local_session(session)
        shared = self._load_shared_session(session_id)
        if shared is not None:
            with self._lock:
                # Re-adjudicate at install time (mirrors the merge install
                # guard): a newer local snapshot installed after the
                # decode's version guards must not be overwritten by this
                # stale decode, which would silently drop it from the map
                # and hand the caller the older snapshot. Spare the newer
                # local object; a later fetch re-decides against the
                # advanced shared record.
                current = self._sessions.get(session_id)
                current_version = getattr(current, "shared_version", None)
                if (
                    current is not None
                    and type(current_version) is int
                    and current_version > shared.shared_version
                ):
                    shared = current
                else:
                    self._sessions[session_id] = shared
            # Hydration inserts into the same map; cap it here too so an
            # attacker cannot grow the map by probing many valid ids.
            self._evict_sessions_if_needed()
        return shared

    def remove_session(
        self,
        session_id: str,
        *,
        _expected_session: Optional[Session] = None,
        _expected_version: Optional[int] = None,
    ) -> Optional[Session]:
        """Remove a local and shared session.

        The authoritative cross-worker record is deleted BEFORE local
        ownership is dropped. A failed delete leaves the local entry intact,
        so a still-live Valkey record cannot resurrect a session that this
        worker just reported as removed.

        When ``_expected_session`` is given (the exact snapshot object the
        caller validated as dead), identity is revalidated before the
        shared delete and again before the local pop: a replacement or
        rehydrated object registered under the same id between validation
        and either step is spared, instead of being deleted/popped on the
        old snapshot's say-so. ``_expected_version`` pins the CAS version
        captured at validation (see ``_delete_shared_session``) so a
        refresh+persist on the same object in between also spares it.
        Legacy callers passing only an id keep the unconditional behaviour.
        """
        if (
            _expected_session is not None
            and self._sessions.get(session_id) is not _expected_session
        ):
            return None
        if not self._delete_shared_session(
            session_id,
            _expected_session=_expected_session,
            _expected_version=_expected_version,
        ):
            return None
        with self._lock:
            if (
                _expected_session is not None
                and self._sessions.get(session_id) is not _expected_session
            ):
                return None
            session = self._sessions.pop(session_id, None)
        return session

    def can_resume_session(
        self, session_id: str, user_id: int, auth_session_id: Any = _UNSET_AUTH_SESSION
    ) -> bool:
        """
        Check if a session can be resumed.

        Args:
            session_id: Session ID to check
            user_id: User ID attempting resume
            auth_session_id: Auth-session binding of the presenter's
                verified token. When supplied (the RESUME handler always
                does), a presenter bound to a different auth session than
                the one that created the gateway session is refused even
                though the user matches. The default sentinel preserves
                the legacy two-argument behaviour for internal callers
                that have no presenter binding to check.

        Returns:
            True if session can be resumed
        """
        session = self.get_session(session_id, refresh=True)
        if not session:
            return False

        if session.user_id != user_id:
            return False

        if auth_session_id is not _UNSET_AUTH_SESSION and not (
            _auth_session_binding_matches(session.auth_session_id, auth_session_id)
        ):
            # Refused for THIS presenter only: the session may still be
            # resumable by its originating login, so do not remove it.
            return False

        # The inactivity timeout alone is insufficient: activity is refreshed
        # on every resume/dispatch, so a session created long ago (possibly
        # before a privilege/ban/membership change) would otherwise stay
        # resumable forever. Revalidate the persisted creation time too.
        # Pin the CAS version from the fetched snapshot BEFORE the
        # creation check: a refresh+persist on this same object landing
        # during (or after) that check must mismatch the removal below,
        # not be re-read as the expected version at the call site.
        expected_version = session.shared_version
        if not self._session_creation_valid(session.created_at_epoch):
            # Bind the removal to the exact snapshot validated above: a
            # replacement registered under the same id in between must not
            # be deleted/popped on this snapshot's say-so.
            with self._lock:
                still_invalid = self._sessions.get(
                    session_id
                ) is session and not self._session_creation_valid(
                    session.created_at_epoch
                )
            if still_invalid:
                self.remove_session(
                    session_id,
                    _expected_session=session,
                    _expected_version=expected_version,
                )
            return False

        timeout_seconds = self._session_timeout_ms / 1000
        if time.time() - session.last_activity_epoch > timeout_seconds:
            # Revalidate identity and idleness under the lock right before
            # the shared delete: a record_event/resume refresh landing
            # between the fetch above and here spares the session, exactly
            # as the stale sweeps revalidate their snapshots.
            with self._lock:
                still_expired = (
                    self._sessions.get(session_id) is session
                    and time.time() - session.last_activity_epoch > timeout_seconds
                )
                # Pin the version under the same lock: a refresh+persist on
                # this object after the unlock must not be re-read as the
                # expected CAS version by the delete below.
                expected_version = session.shared_version
            if still_expired:
                self.remove_session(
                    session_id,
                    _expected_session=session,
                    _expected_version=expected_version,
                )
            return False

        return True

    def _shared_connection_is_live(self, user_id: int, connection_id: str) -> bool:
        """Whether ``connection_id`` still holds a counted slot in the registry.

        A RESUME moving a session onto another worker must be admitted at the
        per-user cap exactly like the same-worker move (``old_conn_id in
        self._connections``). The shared session snapshot names the previous
        socket, but that socket may live on a sibling: its bounded lease and
        ``<worker>:<conn>`` registry member are the shared proof that it is
        still counted. Best effort -- any broker problem reports "not live" so
        the caller keeps the conservative cap check.
        """
        if not valkey_available():
            return False
        client = get_valkey_client()
        if not client:
            return False
        try:
            info = cast(
                Dict[Any, Any], client.hgetall(connection_info_key(connection_id))
            )
        except Exception:
            return False
        raw_expiry = info.get("expires_at") or info.get(b"expires_at")
        raw_owner = info.get("worker") or info.get(b"worker")
        if raw_expiry is None or raw_owner is None:
            return False
        if _bounded_lease_deadline_ms(raw_expiry, _now_ms()) is None:
            # Expired, unreadable or out-of-range: not shared proof of life,
            # so the caller keeps the conservative cap check.
            return False
        owner = raw_owner
        if isinstance(owner, bytes):
            owner = owner.decode("utf-8", "replace")
        try:
            return bool(
                client.sismember(
                    connection_registry_key(user_id), f"{owner}:{connection_id}"
                )
            )
        except Exception:
            # A minimal client without SISMEMBER cannot prove the member
            # exists; fall back to the conservative cap check.
            return False

    def resume_session(
        self,
        connection: Connection,
        session_id: str,
        sequence: int,
        auth_session_id: Any = _UNSET_AUTH_SESSION,
    ) -> Optional[Session]:
        """
        Resume an existing session.

        Args:
            connection: New connection
            session_id: Session ID to resume
            sequence: Last sequence number received
            auth_session_id: Verified auth-session binding snapshot for
                this attempt (see ``can_resume_session``). When supplied
                (the RESUME handler always does), both the defense-in-
                depth origin check and the unbound-session heal below
                adjudicate against this verdict rather than the value
                live on the connection at call time, so a concurrent
                winner that bound only its auth session after the
                handler's check cannot lend this presenter its login
                (or be healed into an unbound session entry) here. The
                sentinel default preserves the legacy read-the-
                connection behaviour for direct/internal callers.

        Returns:
            Resumed session or None
        """
        presenter_auth_session_id = (
            getattr(connection, "auth_session_id", None)
            if auth_session_id is _UNSET_AUTH_SESSION
            else auth_session_id
        )
        session = self.get_session(session_id, refresh=True)
        if not session:
            return None

        # Defense in depth: direct callers may skip ``can_resume_session``.
        # Never resume a session whose persisted creation time is past the
        # absolute lifetime, even if its activity timestamp is still fresh.
        # Pin the CAS version from the fetched snapshot BEFORE the
        # creation check, as in can_resume_session: a refresh+persist on
        # this same object landing during (or after) that check must
        # mismatch the removal below, not be re-read as the expected
        # version at the call site.
        expected_version = session.shared_version
        if not self._session_creation_valid(session.created_at_epoch):
            with self._lock:
                still_invalid = self._sessions.get(
                    session_id
                ) is session and not self._session_creation_valid(
                    session.created_at_epoch
                )
            if still_invalid:
                self.remove_session(
                    session_id,
                    _expected_session=session,
                    _expected_version=expected_version,
                )
            return None

        # Same defense in depth for the auth-session binding: a connection
        # bound to a different auth session than the session's origin must
        # not take it over (and replay its buffer) even for the same user.
        # Unbound presenters (``None``) keep the legacy behaviour; a
        # successful resume below heals an unbound session to the
        # presenter's binding so later resumes are checked strictly.
        if not _auth_session_binding_matches(
            session.auth_session_id, presenter_auth_session_id
        ):
            return None

        # A cursor below the replay floor cannot be served the frames that
        # already left the window: replaying would silently skip them. Refuse
        # so the RESUME handler answers INVALID_SESSION (d: false) and the
        # client re-IDENTIFYs for a fresh READY instead of resuming into an
        # incomplete event stream. Cursors at or above the floor replay
        # completely; a cursor ahead of the mark keeps the documented
        # lower-bound behaviour (the mark is never moved backwards).
        if not session.can_replay_from(sequence):
            logger.info(
                f"Session {session_id}: refusing RESUME from seq {sequence} "
                f"below replay floor {session.replay_floor}"
            )
            return None

        # Enforce the same per-user connection cap IDENTIFY enforces. A resume
        # whose previous socket is still tracked locally only MOVES the slot:
        # resume_session() disconnects that old socket and discards it from the
        # user's set below, so the count does not grow and the resume is safe.
        # The same holds when the previous socket lives on a SIBLING worker:
        # the shared snapshot names it and its registry member is dropped
        # below, so the slot moves instead of multiplying.
        # A session whose old socket is already gone, however, allocates a
        # brand-new counted connection. Without this check a client could churn
        # IDENTIFY/disconnect to accumulate resumable sessions, then resume them
        # all and hold unbounded live sockets past max_connections_per_user.
        # Check before taking the lock so can_user_connect() may do its (local
        # or Valkey) count read without deadlocking on this lock.
        old_conn_id = session.connection_id
        old_conn_is_live = bool(old_conn_id and old_conn_id in self._connections)
        if not old_conn_is_live and old_conn_id:
            # The previous socket may live on a sibling worker. Its slot is
            # still counted in the shared registry, and this resume MOVES it
            # (the member is dropped below), so it must not be treated as a
            # brand-new connection that grows past the cap.
            old_conn_is_live = self._shared_connection_is_live(
                session.user_id, old_conn_id
            )
        if not old_conn_is_live and not self.can_user_connect(session.user_id):
            logger.warning(
                f"User {session.user_id} exceeded max connections; resume rejected"
            )
            return None

        healed_origin = False
        with self._lock:
            # Revalidate under the lock before mutating anything: the
            # checks above ran before the cap check, and a concurrent
            # winner resuming this same (still unbound at check time)
            # session in that window heals its origin to the winner's
            # login -- or a refresh installs a replacement object.
            # Proceeding on the stale verdict would let this presenter
            # own a session bound to another login; the heal below
            # (``is None``) alone does not refuse that takeover.
            if self._sessions.get(session_id) is not session:
                return None
            if not _auth_session_binding_matches(
                session.auth_session_id, presenter_auth_session_id
            ):
                return None
            old_conn_id = session.connection_id
            if old_conn_id and old_conn_id in self._connections:
                old_conn = self._connections[old_conn_id]
                old_conn.set_disconnected()

            session.connection_id = connection.connection_id
            healed_origin = (
                session.auth_session_id is None
                and presenter_auth_session_id is not None
            )
            if session.auth_session_id is None:
                # Heal a legacy/bot-era unbound session to the presenter's
                # verified binding; persisted below with the snapshot.
                session.auth_session_id = presenter_auth_session_id
            # The client may have received fewer events than this worker has
            # persisted. Never move the session sequence backwards during a
            # cross-worker resume; the next dispatch must remain monotonic.
            # Heal a malformed mark before the bare ``max``: comparing a
            # string mark against the client's int raised ``TypeError``
            # mid-resume, and a bool/float mark survived to seed the
            # socket counter/ceiling below verbatim.
            session._raise_sequence_to_buffered_max()
            # Fold the client mark in only when it is the plain
            # non-negative int every other ``s`` consumer requires. The
            # previous ``int(sequence)`` coerced a malformed client mark
            # into the watermark: ``9.9`` truncated to ``9`` and ``"9"``
            # parsed to ``9`` (a mark no frame ever carried), ``True``
            # claimed ``s=1``, and ``None``/``NaN``/``inf`` raised
            # mid-resume -- after the old socket was disconnected and
            # ``connection_id`` overwritten above. A malformed mark is
            # ignored; the healed session mark stands. (The RESUME
            # handler already bounds the wire value via
            # ``bounded_resume_sequence``; this guards direct callers.)
            if type(sequence) is int and sequence >= 0:
                session.sequence = max(session.sequence, sequence)
            # Seed the counter/ceiling below from a mark reconciled with
            # the buffer it ships with (see _session_to_payload): a local
            # copy refreshed only from itself can carry buffered frames
            # above a lagging sequence.
            session._raise_sequence_to_buffered_max()
            session.update_activity()

            user_conns = self._user_connections.setdefault(session.user_id, set())
            if old_conn_id:
                user_conns.discard(old_conn_id)
            user_conns.add(connection.connection_id)

        # Never hand a resuming client the cached intent mask verbatim. A
        # persisted/stale session can carry privileged bits (or a corrupted
        # value) that IDENTIFY would reject; strip them fail-closed here so a
        # RESUME cannot re-escalate privileges. Heal the cached value too, so
        # the sanitized mask is what gets persisted for sibling workers.
        resume_intents = _safe_resume_intents(session.intents)
        session.intents = resume_intents
        # Heal the replay buffer too: a stale session can hold frames recorded
        # under privileged intents that the resumed connection no longer has.
        session.prune_replay_events_for_intents(resume_intents)
        # Publish through the CAS before this socket is bound, identified
        # or handed the replay buffer -- for every resume, not only a
        # heal. Cross-worker counterpart of the under-lock revalidation
        # above: this worker's lock cannot see a sibling winner that
        # resumed (and persisted) this session during the cap-check
        # window, and that winner's snapshot is already the shared
        # origin. The version CAS is the only serializer that can see
        # it, so this attempt must WIN the CAS first. A lost CAS means
        # the shared session has moved on under a winner: proceeding
        # would identify this socket on a stale copy and replay its
        # buffer while the authoritative record belongs to the winner
        # (for a heal, a session bound to another login). Roll a local
        # heal back so a later refresh/merge cannot resurrect it.
        if not self._persist_session(session):
            if healed_origin:
                with self._lock:
                    if (
                        self._sessions.get(session_id) is session
                        and session.auth_session_id is not None
                        and str(session.auth_session_id)
                        == str(presenter_auth_session_id)
                    ):
                        session.auth_session_id = None
            return None
        if auth_session_id is not _UNSET_AUTH_SESSION:
            # Mirror create_session: the socket's own binding records this
            # attempt's verdict, not a late rebind (revoke matching).
            connection.auth_session_id = presenter_auth_session_id
        connection.set_identified(session.user_id, session_id, resume_intents)
        connection.sequence = session.sequence
        # Everything already recorded in the replay buffer is at or below this
        # mark and is eligible for RESUME replay. A frame fanned out live on
        # this connection after the resume gets a strictly higher sequence, so
        # the replay must stop at the mark instead of re-sending it (the same
        # frame would reach the client twice: once live, once from the buffer).
        connection.resume_replay_ceiling = session.sequence

        # Valkey I/O outside the lock. The NEW connection id must be
        # registered immediately: without this, get_user_connection_count
        # undercounts after every resume and the global 5-connection cap
        # could be bypassed via repeated resume churn.
        self._valkey_register_connection(session.user_id, connection.connection_id)
        if old_conn_id and old_conn_id != connection.connection_id:
            # Drop the OLD member from the user's global set right away so
            # the count stays accurate even before the old socket's cleanup
            # runs. Deliberately srem-only (no decr): stats:total_connections
            # stays balanced because the old socket's eventual
            # remove_connection() performs the matching decr for the incr
            # this resume just issued for the new connection id.
            self._valkey_drop_connection_member(session.user_id, old_conn_id)

        return session

    def _valkey_drop_connection_member(self, user_id: int, connection_id: str) -> None:
        """Remove a connection from the user's global set WITHOUT decr.

        Used when resuming: the old connection id must stop counting
        toward the per-user cap immediately, but its
        ``stats:total_connections`` decrement still belongs to the old
        socket's own cleanup path.
        """
        if not valkey_available():
            return
        client = get_valkey_client()
        if not client:
            return
        try:
            # CROSS-WORKER RESUME: the set member was registered by the
            # worker that owned the OLD connection as
            # ``<that worker's id>:<conn_id>`` — not ours. Read the owner
            # from conn:{id}:info (written at registration time) and srem
            # under THAT prefix; otherwise the stale member survives until
            # the 24h TTL and inflates get_user_connection_count past the
            # per-user connection cap. Fall back to our own worker id when
            # the info hash has already expired (same-worker case).
            owner_worker = client.hget(connection_info_key(connection_id), "worker")
            if isinstance(owner_worker, bytes):
                owner_worker = owner_worker.decode("utf-8", "replace")
            if not owner_worker:
                owner_worker = self._worker_id
            client.srem(
                connection_registry_key(user_id),
                f"{owner_worker}:{connection_id}",
            )
        except Exception as e:
            logger.debug(f"Valkey connection member drop failed: {e}")

    def record_event(
        self,
        session_id: str,
        event: Dict[str, Any],
        *,
        authz_scope: Optional[tuple] = None,
    ) -> None:
        """
        Record an event for potential replay.

        Args:
            session_id: Session ID
            event: Event data with sequence number
            authz_scope: Optional ``(server_id, channel_id)`` routing scope the
                frame was authorised for at dispatch time. It is stamped onto a
                *copy* of the frame under ``REPLAY_SCOPE_KEY`` so RESUME can
                re-check the viewer's current membership/visibility before
                replaying a private channel event. Storing it on a copy keeps
                the live frame (and its wire shape) untouched.
        """
        session = self.get_session(session_id)
        if session:
            recorded = dict(event)
            if authz_scope is not None:
                recorded[REPLAY_SCOPE_KEY] = [
                    _replay_scope_id(authz_scope[0]),
                    _replay_scope_id(authz_scope[1]),
                ]
            session.add_replay_event(recorded)
            # Heal/sanitize the mark first (a malformed in-memory mark must
            # not reach the bare ``max`` below), then advance it past this
            # live frame. Only a plain-int ``s`` may raise the mark --
            # exactly as ``add_replay_event`` and every other ``s``
            # consumer order it. The previous ``(int, float)`` gate let a
            # float frame truncate-raise the watermark, a bool frame claim
            # ``s=1``, and ``int(nan)`` raise ``ValueError`` out of the
            # dispatch path. A plain-int frame still advances the mark
            # even when ``add_replay_event`` dropped it oversized: it was
            # delivered live and must never be reissued.
            # ``add_replay_event`` already healed a malformed mark at entry
            # (its own guard runs before the size check), so the mark is a
            # plain int here and the scan below would only re-walk the whole
            # buffer per event. Keep the heal as a cheap conditional: it is
            # a no-op today, and still protects the bare ``max`` if the
            # primitive's contract ever changes.
            if type(session.sequence) is not int:
                session._raise_sequence_to_buffered_max()
            event_sequence = event.get("s")
            if type(event_sequence) is int:
                session.sequence = max(session.sequence, event_sequence)
            session.update_activity()
            self._persist_session(session)

    def get_replay_events(
        self, session_id: str, after_sequence: int
    ) -> List[Dict[str, Any]]:
        """
        Get events to replay after resume.

        Args:
            session_id: Session ID
            after_sequence: Last sequence received by client

        Returns:
            List of events to replay
        """
        session = self.get_session(session_id)
        if not session:
            return []
        return session.get_replay_events(after_sequence)

    def get_connections_for_users(self, user_ids: List[int]) -> List[Connection]:
        """
        Get all connections for a list of users.

        Duplicate ids are collapsed before lookup, and a connection is returned
        at most once even if it appears under more than one requested user.
        Direct dispatcher callers (gateway opcodes, typing/presence relays)
        bypass ``EventRouter``'s recipient dedupe, so without this guard a
        repeated user id fanned the same frame out to the same socket more
        than once: extra sequence numbers, duplicate replay entries and wasted
        serialization/send work for every recipient. First-seen order is kept
        so fan-out remains deterministic.

        Args:
            user_ids: List of user IDs

        Returns:
            List of distinct authenticated connections
        """
        connections: List[Connection] = []
        seen_users: Set[int] = set()
        seen_connections: Set[str] = set()
        with self._lock:
            for user_id in user_ids:
                if user_id in seen_users:
                    continue
                seen_users.add(user_id)
                conn_ids = self._user_connections.get(user_id, set())
                for cid in conn_ids:
                    if cid in seen_connections:
                        continue
                    conn = self._connections.get(cid)
                    if conn and conn.is_authenticated:
                        seen_connections.add(cid)
                        connections.append(conn)
        return connections

    def cleanup_stale_sessions(self) -> int:
        """
        Remove stale sessions that have timed out.

        Returns:
            Number of sessions removed
        """
        now = time.monotonic()
        timeout_seconds = self._session_timeout_ms / 1000
        # Snapshot the session objects, not just their ids: the scan is a
        # hint, not a claim. Disconnect/resume traffic between the scan and
        # a session's turn refreshes ``last_activity`` (record_event /
        # resume_session) or attaches a live connection, and the shared
        # delete below is Valkey I/O outside the lock -- a resume landing
        # in that window must spare the session. Re-validate identity,
        # idleness and connectionlessness at each turn, before the shared
        # delete AND again before the local pop (a refresh/resume can
        # also land while the delete itself is in flight), and count only
        # sessions this sweep actually removed. Mirrors the voice
        # stale-connection sweep's snapshot revalidation.
        stale_snapshot = []

        with self._lock:
            for session_id, session in self._sessions.items():
                if now - session.last_activity > timeout_seconds:
                    if session.connection_id not in self._connections:
                        stale_snapshot.append((session_id, session))

        def _still_stale(session_id: str, session: Session, at: float) -> bool:
            # Caller must hold ``self._lock``.
            return (
                self._sessions.get(session_id) is session
                and at - session.last_activity > timeout_seconds
                and session.connection_id not in self._connections
            )

        # Delete the shared copy first, then drop local ownership only on
        # success. A failed broker delete must not tell callers the session
        # is gone while Valkey still lets a sibling rehydrate it.
        removed = 0
        for session_id, session in stale_snapshot:
            with self._lock:
                if not _still_stale(session_id, session, time.monotonic()):
                    continue
                # Pin the CAS version at revalidation (see the eviction
                # loop): a refresh+persist on this same object before the
                # delete must fail the CAS closed, not supply its version.
                expected_version = session.shared_version
            if not self._delete_shared_session(
                session_id,
                _expected_session=session,
                _expected_version=expected_version,
            ):
                continue
            with self._lock:
                if not _still_stale(session_id, session, time.monotonic()):
                    continue
                self._sessions.pop(session_id, None)
            removed += 1

        return removed

    def clear_all_global_sessions(self) -> None:
        """Clear all connections belonging to this worker from Valkey (on shutdown)."""
        if not valkey_available():
            return

        client = get_valkey_client()
        if not client:
            return

        try:
            # 1. Get all identified users for this worker
            with self._lock:
                users = list(self._user_connections.keys())

            # 2. Remove each connection from Valkey
            for user_id in users:
                conn_ids = self._user_connections.get(user_id, set())
                for cid in list(conn_ids):
                    self._valkey_unregister_connection(user_id, cid)

            logger.info(f"Cleared all Valkey sessions for worker {self._worker_id}")
        except Exception as e:
            logger.debug(f"Valkey global session cleanup failed: {e}")

    def get_all_connections(self) -> List[Connection]:
        """
        Get all connections across all users.

        Returns:
            List of all connections (authenticated and unauthenticated)
        """
        with self._lock:
            return list(self._connections.values())

    def get_stats(self) -> Dict[str, int]:
        """Get session manager statistics."""
        with self._lock:
            active_connections = sum(
                1
                for c in self._connections.values()
                if c.state == ConnectionState.READY
            )
            return {
                "total_connections": len(self._connections),
                "active_connections": active_connections,
                "total_sessions": len(self._sessions),
                "unique_users": len(self._user_connections),
            }
