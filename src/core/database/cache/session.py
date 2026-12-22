"""
Session cache helpers.

Provides cache_session, get_cached_session, invalidate_session,
invalidate_user_sessions, and server cache invalidation helpers.
"""

import time
from typing import Any, Dict, Optional

import utils.logger as logger
from ..valkey_client import (
    get_client,
    is_available,
    ValkeyOperationError,
)
from .operations import (
    _clear_shared_backed,
    cache_delete,
    cache_set,
    invalidate_key_and_variants,
    invalidate_pattern,
)
from .base import default_ttl, mem_cache_delete, mem_cache_get, mem_cache_matching_keys
from .request_local import coalesced_cache_get, invalidate_request_key
from .decorators import clear_flight_for_key


def _glob_safe_id(value: Any) -> Optional[str]:
    """Canonical string form of an integer id, or ``None`` if unsafe.

    The invalidation helpers splice ids into glob patterns. A value carrying
    glob metacharacters (``*``, ``?``, ``[...]``) — e.g. ``"1:*"`` — would widen
    the pattern and evict other users'/servers' cache entries, letting a caller
    that reaches these helpers with a non-numeric id wipe unrelated caches.
    Only a purely decimal id is accepted; it is normalised via ``int`` so the
    pattern matches exactly one numeric segment.
    """
    text = str(value)
    if not text.isdigit():
        return None
    # ``isdigit`` also accepts non-decimal digit characters (e.g. superscripts
    # such as "²") that ``int`` cannot parse. Letting that ValueError escape
    # would turn a malformed id into an unhandled exception; treat it like any
    # other unsafe id instead.
    try:
        return str(int(text))
    except (ValueError, TypeError):
        return None


# The ``user_sessions:<uid>`` SET is a cache-invalidation index, not a
# durable session store: payloads live under ``session:<sid>`` with their own
# TTL. Before this bound, every ``cache_session`` issued an ``SADD`` with no
# cap and no expiry, and the only removal was an explicit
# ``invalidate_session(sid, user_id)``. A payload that expired via TTL, was
# evicted under memory pressure, or was registered by a worker that later
# crashed therefore left a permanent member. Across worker churn the SET grew
# without bound and made "does this user have cached sessions?" (and the count
# returned by ``invalidate_user_sessions``) false-positive.
_MAX_USER_SESSION_INDEX_MEMBERS = 64
_USER_SESSION_INDEX_TTL_FACTOR = 2

# The index bound above is enforced on OUR writes, but the SET is shared: a
# peer running older code (or writing the index directly) can still leave far
# more members than this worker's write-time cap. Cap what one revalidation
# pass inspects instead of issuing one EXISTS per member of the whole set.
# Uninspected members are left for a later pass (SMEMBERS order is not stable
# across calls, so every member is eventually checked).
_MAX_USER_SESSION_INDEX_INSPECT = 256
#: Maximum ids packed into a single SREM. Keeps the broker command bounded
#: even if the inspection cap is raised for a larger deployment.
_USER_SESSION_INDEX_SREM_CHUNK = 100

# MULTI-NODE: the write path used to be a non-atomic read-then-write on this
# shared SET -- SMEMBERS + one EXISTS per member, a Python-side cap decision,
# then SADD and EXPIRE as separate commands. Two workers registering sessions
# for the same user both read the pre-add SET, both decided the cap still had
# room, and both SADDed, so the hard cap was exceeded by the number of racing
# workers (a lost update on the membership decision). Bundle the prune, cap,
# SADD and TTL refresh into ONE atomic script so the cap is decided against the
# set's authoritative state at mutation time.
#   KEYS[1] = user_sessions:<uid>
#   ARGV[1] = incoming session id
#   ARGV[2] = hard member cap
#   ARGV[3] = bounded liveness-inspection cap
#   ARGV[4] = safety TTL in seconds
#   ARGV[5] = key prefix used for the session:<sid> payload keys
_USER_SESSION_INDEX_ADD_SCRIPT = """
local index = KEYS[1]
local incoming = ARGV[1]
local cap = tonumber(ARGV[2])
local inspect_cap = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])
local prefix = ARGV[5]

local members = redis.call('SMEMBERS', index)
local live = {}
local stale = {}
local seen = 0
for _, sid in ipairs(members) do
    seen = seen + 1
    if seen <= inspect_cap then
        if redis.call('EXISTS', prefix .. 'session:' .. sid) == 1 then
            table.insert(live, sid)
        else
            table.insert(stale, sid)
        end
    else
        -- Uninspected members stay presumed-live, matching the read-side
        -- sweep: never evict a session whose payload we did not check.
        table.insert(live, sid)
    end
end
for _, sid in ipairs(stale) do
    redis.call('SREM', index, sid)
end

-- Add first, then cap against the authoritative post-add size: a sibling's
-- freshly added member can never be dropped on the basis of a stale snapshot.
-- SADD is idempotent for a re-cached session id.
redis.call('SADD', index, incoming)
local surplus = redis.call('SCARD', index) - cap
if surplus > 0 then
    for _, sid in ipairs(live) do
        if surplus <= 0 then break end
        if sid ~= incoming then
            redis.call('SREM', index, sid)
            surplus = surplus - 1
        end
    end
end
redis.call('EXPIRE', index, ttl)
return 1
"""


def _add_user_session_index_member_atomic(
    client: Any, user_id: int, session_id: str, ttl: int
) -> Optional[bool]:
    """Prune + cap + SADD + EXPIRE the shared index in one atomic round trip.

    Tri-state: ``True`` on script success; ``False`` ONLY when the client
    exposes no script surface, so the caller may degrade to the legacy
    sequence; ``None`` when a script surface exists but the script failed.
    ``None`` is the no-fallback signal: the caller must not run the trailing
    non-atomic prune/cap/SADD/EXPIRE after a failed script, because that
    sequence decides from a stale SMEMBERS snapshot -- a sibling's fresh
    atomic member could be SREM'd as surplus (or a stale member kept) in the
    gap, reintroducing exactly the race the atomic script exists to close.
    Conflating "script failed" with "no script surface" was the same
    trailing-write race fixed for the recent-messages list rebuild.
    """
    eval_lua = getattr(client, "eval_lua", None)
    if not callable(eval_lua):
        return False
    try:
        eval_lua(
            _USER_SESSION_INDEX_ADD_SCRIPT,
            [f"user_sessions:{user_id}"],
            [
                session_id,
                _MAX_USER_SESSION_INDEX_MEMBERS,
                _MAX_USER_SESSION_INDEX_INSPECT,
                ttl,
                getattr(client, "key_prefix", ""),
            ],
        )
    except Exception as e:
        logger.debug(f"Atomic session-index add failed for user {user_id}: {e}")
        return None
    return True


def _live_user_session_ids(client: Any, user_id: int) -> list:
    """Return index members whose ``session:<sid>`` payload is still live.

    Stale members (expired/evicted payloads, or entries written by a worker
    that has since crashed) are removed from the index as a side effect, so
    the index cannot grow forever and cannot report sessions that no longer
    exist. Best effort: a Valkey error leaves the index untouched.
    """
    key = f"user_sessions:{user_id}"
    try:
        members = sorted(client.smembers(key))
        if not members:
            return []
        # Inspect only a bounded prefix of the cross-worker SET. A TTL probe
        # for every member made one pass O(all sessions) on the shared broker;
        # members past the cap are revisited by a later pass.
        limit = min(len(members), _MAX_USER_SESSION_INDEX_INSPECT)
        inspected = members[:limit]
        live = [sid for sid in inspected if client.exists(f"session:{sid}")]
        live_ids = set(live)
        stale = [sid for sid in inspected if sid not in live_ids]
        if stale:
            for start in range(0, len(stale), _USER_SESSION_INDEX_SREM_CHUNK):
                client.srem(key, *stale[start : start + _USER_SESSION_INDEX_SREM_CHUNK])
        # Members past the inspection cap were NOT validated this pass. Keep
        # them as presumed-live so callers (bulk invalidation / index capping)
        # never drop a session we did not check.
        return live + members[limit:]
    except ValkeyOperationError as e:
        logger.debug(f"Could not prune session index for user {user_id}: {e}")
        return []


def _bound_user_session_index(client: Any, user_id: int, reserve: int = 1) -> None:
    """Drop stale and surplus index members before a new one is added.

    ``reserve`` slots are left free for the caller's incoming member. The cap
    bounds Valkey memory even when a user's sessions are all still live;
    losing an index entry only disables bulk invalidation of that one
    session -- its payload still expires on its own TTL and
    ``invalidate_session`` still works by id.
    """
    live = _live_user_session_ids(client, user_id)
    limit = max(0, _MAX_USER_SESSION_INDEX_MEMBERS - reserve)
    if len(live) > limit:
        drop = live[: len(live) - limit]
        try:
            client.srem(f"user_sessions:{user_id}", *drop)
        except ValkeyOperationError as e:
            logger.debug(f"Could not cap session index for user {user_id}: {e}")


# Broker deletes are chunked so one bulk invalidation cannot build an
# oversized DEL command, mirroring operations._INVALIDATE_DELETE_BATCH and
# rate_limit._COUNTER_DELETE_BATCH.
_USER_SESSION_DELETE_BATCH = 500


def _shared_user_session_teardown(client: Any, keys: list) -> bool:
    """Delete the authoritative Valkey session payloads and user index.

    Returns ``True`` only when every shared key was handed to the broker
    without error. A broker failure returns ``False`` so the caller keeps its
    local L1 ownership and reports a zero removal count instead of a release
    the shared store never saw -- the same fail-closed ordering as
    connection/session/lease release, namespace-cache invalidation and
    rate-limit counter resets.

    Eviction is per landed delete chunk (mirroring
    ``operations._invalidate_pattern_unchecked``): chunks that already
    landed deleted their shared copies for good, so their local
    provenance/L1 copies are dropped then and there, on success and on a
    later failure alike -- a local-only L1 copy would otherwise keep
    serving a revoked session through the legacy ``cache_get``
    fall-through (it has no shared-backed mark to trigger the
    definitive-miss eviction). Keys in the failed/later chunks keep
    local state so the teardown can be retried. Eviction is by landed
    key, not left to the caller's payload-shaped memory sweep: that
    sweep re-derives ownership from the stored payload (dict +
    matching ``user_id``), so a landed copy whose payload does not
    pass the sniff (string-form ``user_id``, non-dict legacy value)
    survived a successful teardown with its provenance already
    cleared. The caller sweep still runs for local-only sessions that
    were never in the deleted key set.
    """
    landed_keys: list = []
    try:
        for start in range(0, len(keys), _USER_SESSION_DELETE_BATCH):
            chunk = keys[start : start + _USER_SESSION_DELETE_BATCH]
            client.delete(*chunk)
            landed_keys.extend(chunk)
            for key in chunk:
                _clear_shared_backed(key)
                mem_cache_delete(key)
    except Exception as e:
        for key in landed_keys:
            _clear_shared_backed(key)
            mem_cache_delete(key)
        logger.warning(f"Shared user-session teardown failed: {e}")
        return False
    return True


def cache_session(
    session_id: str, user_id: int, data: Dict[str, Any], ttl: Optional[int] = None
) -> bool:
    """Cache a user session.

    Works with Valkey when connected (also tracking the user's session set for
    bulk invalidation); otherwise falls back to the in-memory tier so the
    session is still served from cache in single-node deployments.
    """
    # The authenticated ``user_id`` and server-generated ``created_at`` are
    # trusted ownership/audit fields: they must win over any same-named key in
    # ``data``. Previously ``**data`` was unpacked last, so a payload carrying
    # ``{"user_id": <other>}`` reassigned the session to a different tenant —
    # ``invalidate_user_sessions(<other>)`` then evicted this session while the
    # real owner's logout-left-everywhere no longer touched it (cross-tenant
    # cache leak / invalidation bypass). Unpack ``data`` first and set the
    # trusted fields afterwards so they cannot be spoofed.
    session_data: Dict[str, Any] = {
        **data,
        "user_id": user_id,
        "created_at": time.time(),
    }

    try:
        session_ttl = ttl if ttl is not None else default_ttl("session")
        session_key = f"session:{session_id}"
        stored = cache_set(session_key, session_data, ttl=session_ttl)
        # A write in this request must not be masked by an earlier coalesced
        # read of the same key. (Deletes are cleared via mem_cache_delete.)
        invalidate_request_key(session_key)
        client = get_client()
        if client and is_available():
            # Safety net for a user who never logs in again: once no
            # session payload can still be alive, let the whole index
            # expire. Refreshed on every write, so an active user keeps
            # their live index.
            index_ttl = int(max(1, session_ttl)) * _USER_SESSION_INDEX_TTL_FACTOR
            added = _add_user_session_index_member_atomic(
                client, user_id, session_id, index_ttl
            )
            if added is None:
                # Script surface exists but the atomic script failed: leave
                # the shared index exactly as the sibling workers left it.
                # The trailing legacy prune/cap would decide from a stale
                # snapshot taken after the failure and could SREM a fresh
                # sibling member as surplus. Report failure (as a failed
                # legacy SADD did) so the caller knows the index member was
                # not recorded; the payload TTL still bounds the session
                # and a later cache_session retries the atomic add.
                logger.debug(
                    f"Session index add script failed for user {user_id}; "
                    "leaving shared index untouched"
                )
                return False
            if added is False:
                # Degrade safely only for clients with no script surface.
                # The legacy read-then-write can overshoot the cap under
                # concurrent writers, but keeps lightweight test doubles
                # and single-node deployments working.
                _bound_user_session_index(client, user_id)
                client.sadd(f"user_sessions:{user_id}", session_id)
                try:
                    client.expire(f"user_sessions:{user_id}", index_ttl)
                except ValkeyOperationError as e:
                    logger.debug(
                        f"Could not set session index TTL for user {user_id}: {e}"
                    )
        logger.debug(f"Session cached: {session_id} for user {user_id}")
        return stored
    except ValkeyOperationError as e:
        logger.warning(f"Failed to cache session {session_id}: {e}")
        return False


def get_cached_session(session_id: str) -> Optional[Dict[str, Any]]:
    """Get a cached session.

    Repeated lookups of the same session inside one request are coalesced into
    a single backing read; the empty result of a miss is coalesced as well.
    """
    return coalesced_cache_get(f"session:{session_id}")


def invalidate_session(session_id: str, user_id: Optional[int] = None) -> bool:
    """Invalidate a session, fail-closed on the authoritative shared teardown.

    ``cache_delete`` is fail closed: it returns ``False`` and keeps local L1
    when the shared ``session:<sid>`` DELETE fails. That return used to be
    ignored, so a broker error left the payload live in Valkey while this
    worker still SREM'd the ``user_sessions`` index member and reported the
    session invalidated -- a sibling reading the still-live payload (or the
    stale index) resurrected a session the caller had already revoked. Run the
    shared teardown FIRST, drop the registry member only once the payload is
    gone, and report failure on any broker error so the invalidation can be
    retried (no local ownership is dropped on failure).
    """
    if not cache_delete(f"session:{session_id}"):
        return False

    try:
        client = get_client()
        if user_id and client and is_available():
            client.srem(f"user_sessions:{user_id}", session_id)
    except ValkeyOperationError as e:
        logger.warning(f"Failed to drop session index member for {session_id}: {e}")
        return False
    logger.debug(f"Session invalidated: {session_id}")
    return True


def invalidate_user_sessions(user_id: int) -> int:
    """Invalidate all sessions for a user.

    Clears BOTH cache tiers: the Valkey ``user_sessions`` set (when Valkey is
    available) AND the in-memory fallback entries. Previously this was a
    silent no-op whenever Valkey was down, even though ``cache_session``
    keeps serving sessions from the in-memory tier -- "logout everywhere"
    deleted nothing and stale sessions stayed valid until TTL expiry.

    The authoritative shared delete now runs BEFORE local L1 ownership is
    dropped. ``cache_delete`` evicts unconditionally and its return value was
    ignored, so a failed broker DELETE/SREM still produced a positive
    ``invalidated`` count while ``session:<sid>`` and ``user_sessions:<uid>``
    stayed live for sibling workers. On a broker error this returns ``0``
    and leaves local entries intact so a later call can retry both tiers
    (fail closed).
    """
    client = get_client()
    broker = bool(client and is_available())
    session_ids: list = []

    if broker:
        # Only live payloads count as cached sessions; stale index members
        # (TTL expiry / eviction / crashed worker) are pruned first so the
        # returned count is not a false "has sessions" verdict.
        session_ids = _live_user_session_ids(client, user_id)
        keys_to_delete = [f"session:{sid}" for sid in session_ids]
        keys_to_delete.append(f"user_sessions:{user_id}")
        # Authoritative tier first: local eviction is conditional on success.
        if not _shared_user_session_teardown(client, keys_to_delete):
            return 0

    invalidated = len(session_ids)
    if broker:
        # Every L1 session entry is a mirror of a shared payload (cache_set
        # always writes both tiers), so the local sweep only clears them.
        # Counting them would report one logout as several invalidated
        # sessions and inflate a "had sessions" verdict.
        _invalidate_mem_user_sessions(user_id, count=False)
    else:
        invalidated += _invalidate_mem_user_sessions(user_id)
    # Mirror cache_delete's generation/SWR bump without touching the shared
    # tier again (already torn down above).
    for sid in session_ids:
        clear_flight_for_key(f"session:{sid}")
    clear_flight_for_key(f"user_sessions:{user_id}")

    if invalidated == 0:
        logger.debug(f"No cached sessions found for user {user_id}")
    return invalidated


def _invalidate_mem_user_sessions(user_id: int, count: bool = True) -> int:
    """Clear the user's session entries from the in-memory fallback tier.

    Without a shared tier this tier *is* the store, so its removals are
    counted. With a healthy broker the caller has already counted the live
    shared payloads and asks for ``count=False``; the mirrors are still
    evicted but not added to the total.

    Returns the number of memory-tier sessions invalidated. The shared
    ``user_sessions`` index is deleted wholesale by the caller's authoritative
    teardown before this runs, so no shared call is made here: a best-effort
    SREM *after* the local pop reintroduced exactly the local/broker divergence
    this path is meant to prevent.
    """
    # Ownership is re-derived from the stored payload, so compare the
    # canonical decimal form of both sides (via ``_glob_safe_id``): a
    # strict ``!=`` missed a payload whose ``user_id`` was stored in
    # string form (``"9401"`` vs ``9401``). For landed/indexed keys the
    # by-key teardown already dropped the L1 copy regardless of shape;
    # this sweep is the only mechanism for local-only, stale-index and
    # no-shared-tier sessions, where that miss left a revoked session
    # serving locally (and kept its shared-backed mark). A non-numeric
    # target matches nothing -- refuse rather than guess an owner.
    # Non-dict payloads carry no owner at all and are likewise left:
    # evicting them for one user would evict every user's legacy entry.
    target = _glob_safe_id(user_id)
    if target is None:
        return 0
    counted = 0
    for key in mem_cache_matching_keys("session:*"):
        entry = mem_cache_get(key)
        if not isinstance(entry, dict) or _glob_safe_id(entry.get("user_id")) != target:
            continue
        deleted = mem_cache_delete(key)
        # The shared-backed mark described the copy this sweep matched;
        # leaving it would evict a later local-only rewrite of this
        # session id on the next definitive shared miss. Clear it even
        # when the delete reports the entry already gone (expired or
        # concurrently evicted between the get above and this delete):
        # either way the marked copy no longer exists. Only an actual
        # removal counts toward the returned total.
        _clear_shared_backed(key)
        if deleted and count:
            counted += 1
    return counted


def invalidate_user_servers(user_id: int) -> int:
    """Invalidate every per-user server-list cache entry for ``user_id``.

    A user's server list is cached under three independent key shapes:

    * ``user_servers:int:<uid>`` -- ``@cached(prefix="user_servers")`` on
      ``ServerManager.get_servers`` for the default limit (the READY payload's
      call), with ``:limit:int:<n>`` appended for an explicit page.
    * ``user_servers_api:current_user:TokenInfo:<uid>`` -- ``@cached(prefix="user_servers_api")``
      on the ``GET /servers`` route.
    * ``user_servers:<uid>`` -- the plain key written directly by the membership
      helpers in ``servers.manager``.

    The old glob ``servers:*:<uid>*`` matched none of these (they all start with
    ``user_servers``/``user_servers_api``, not ``servers:``), so a membership
    change left stale server lists served until TTL expiry. A later glob
    ``user_servers:int:<uid>:*`` still missed the bare default-limit key that
    READY writes, so the manager tier is now cleared as a base key plus its
    whole ``:*`` namespace. Every glob is anchored around the user id so
    invalidating (e.g.) user 42 does not also evict user 142's entries.
    """
    uid = _glob_safe_id(user_id)
    if uid is None:
        logger.warning(
            "Refusing to build cache invalidation pattern from non-numeric user id %r",
            user_id,
        )
        return 0
    total = 0
    total += invalidate_key_and_variants(f"user_servers:int:{uid}")
    total += invalidate_pattern(f"user_servers:{uid}")
    total += invalidate_pattern(f"user_servers_api:*:TokenInfo:{uid}")
    return total


def invalidate_user_rows(user_id: int) -> int:
    """Invalidate one user's cached rows, never ids that merely contain it.

    The avatar mutation endpoints used ``invalidate_pattern(f"user:*{user_id}*")``:
    the id was a *substring*, so a write for user 42 also evicted every cached
    entry whose id contained ``42`` (142, 420, ...). On a scaled fleet one
    avatar change forced a fleet-wide re-fetch of a high-cardinality namespace,
    and the glob still missed the real ``user_data:int:<uid>`` row written by
    the ``@cached(prefix="user_data")`` reader. Anchor the id to a complete
    segment in every pattern, clear the real row keys, and refuse ids carrying
    glob metacharacters.
    """
    uid = _glob_safe_id(user_id)
    if uid is None:
        logger.warning(
            "Refusing to build user cache invalidation pattern from "
            "non-numeric user id %r",
            user_id,
        )
        return 0
    total = 0
    # Real row key written by @cached(prefix="user_data") and the legacy
    # plain-key tier -- both were missed by the old ``user:*<id>*`` glob.
    total += invalidate_pattern(f"user_data:int:{uid}")
    total += invalidate_pattern(f"user_data:{uid}")
    # Real user row plus typed sub-keys. The trailing ``:`` keeps 42 from
    # matching 420/142, unlike the old leading-and-trailing wildcard glob.
    total += invalidate_pattern(f"user:{uid}")
    total += invalidate_pattern(f"user:{uid}:*")
    # Authenticated /users GET rows keyed on the requester that the old
    # leading-wildcard glob did reach, now anchored to the same id segment.
    total += invalidate_pattern(f"user_api:*:TokenInfo:{uid}")
    total += invalidate_pattern(f"user_api:bot:*:{uid}")
    return total


def invalidate_server(server_id: int) -> int:
    """Invalidate cached state for one server, never the whole namespace.

    The old body was ``invalidate_pattern("servers:*")``: it ignored
    ``server_id`` entirely, so one server update or ownership transfer evicted
    every server's cached entries. In a multi-node deployment that turns a
    single mutation into a fleet-wide re-fetch of a high-cardinality namespace;
    the glob is broad in practice even though it looks anchored. Bound it to
    the mutated server, and cover the ``server:<sid>`` row key written by
    ``ServerManager.get_server`` so the helper clears the entry it names.
    """
    sid = _glob_safe_id(server_id)
    if sid is None:
        logger.warning(
            "Refusing to build cache invalidation pattern from non-numeric "
            "server id %r",
            server_id,
        )
        return 0
    total = 0
    total += invalidate_pattern(f"server:{sid}")
    total += invalidate_pattern(f"servers:{sid}")
    return total


def invalidate_server_channels(server_id: int) -> int:
    """Invalidate one server's channel-list caches, never its neighbours'.

    The old ``channels:*:<sid>*`` glob used the id as a *substring*: a channel
    write on server 1 also evicted every cached entry whose server id contained
    ``1`` (10, 11, 100, ...). On a scaled fleet that turns a single write into
    a fleet-wide re-fetch of a high-cardinality namespace. Anchor the server
    id to a complete segment in the legacy tier, clear the real
    ``server_channels:<sid>`` row key and the ``@cached(prefix="server_channels")``
    row shape (server id is the second typed segment) that the old glob never
    matched at all. The numeric-id guard is unchanged.
    """
    sid = _glob_safe_id(server_id)
    if sid is None:
        logger.warning(
            "Refusing to build cache invalidation pattern from non-numeric "
            "server id %r",
            server_id,
        )
        return 0
    total = 0
    # Legacy ``channels:<viewer>:<sid>:...`` tier: anchor on the sid segment.
    total += invalidate_pattern(f"channels:*:{sid}:*")
    # Real row key written by ServerManager.get_channels / the write paths.
    total += invalidate_pattern(f"server_channels:{sid}")
    # @cached row shape: server id is the second typed segment.
    total += invalidate_pattern(f"server_channels:*:int:{sid}:*")
    return total
