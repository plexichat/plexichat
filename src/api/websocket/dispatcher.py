"""
Gateway dispatcher - Dispatches events to connected clients.
"""

from typing import Any, Dict, Iterable, List, Optional, Tuple, TYPE_CHECKING, cast
import asyncio
import threading
from collections.abc import Mapping

import utils.logger as logger

from src.core.bounded_lru import BoundedLRU
from src.core.events.models import Event
from src.core.events.snowflakes import stringify_snowflake_ids

from .opcodes import GatewayCloseCode, GatewayOpcode
from .connection import Connection
from .session import (
    REPLAY_SCOPE_KEY,
    SessionManager,
    _replay_scope_id,
    connection_info_key,
)
from .intents import filter_event_by_intents
from .rendering import PayloadRenderCache, freeze_payload

if TYPE_CHECKING:
    from src.core.events.manager import EventManager


def _serving_loop() -> Optional[asyncio.AbstractEventLoop]:
    """The process-wide serving loop, only when it is live and running.

    A bound-but-dead or not-yet-started loop must not be used to schedule:
    ``call_soon_threadsafe`` on it either buffers the event forever or raises.
    """
    loop = getattr(GatewayDispatcher, "_serving_loop", None)
    if loop is None or loop.is_closed():
        return None
    is_running = getattr(loop, "is_running", None)
    if is_running is None or not is_running():
        return None
    return loop


#: Sentinel distinguishing "no explicit envelope scope was supplied" from an
#: explicit ``(None, None)`` scope (a real, scope-less event). Legacy payloads
#: arrive without the envelope ``scope`` field and must still be inferred from
#: event data; a present scope is authoritative and must NOT be re-inferred.
_SCOPE_UNSET = object()

#: Sentinel for ``_build_dispatch_payload(authz_scope=...)``: distinguishes a
#: caller that did not supply a scope (single-target callers, which still
#: derive it from the event) from a caller that supplied ``None`` (a genuinely
#: scope-less event whose scope was already derived once for the whole fan-out).
_AUTHZ_SCOPE_UNSET = object()

#: Sentinel distinguishing an absent replay-scope marker from a present-but-
#: malformed one (both fail closed, but only the latter is logged as tampering).
_MISSING = object()

#: Sentinel for the live gate's ``channel_exists_verdict``. A genuine
#: ``False`` verdict ("no such channel") is distinct from "no verdict
#: supplied", so ``None`` cannot double as the unset marker.
_CHANNEL_EXISTS_UNSET = object()

#: Sentinel for ``_build_dispatch_payload``'s fan-out-supplied replay scope.
#: ``None`` is a legitimate (scope-less) verdict, so it cannot double as unset.
_REPLAY_SCOPE_UNSET = object()

#: Fan-out-supplied PRESENCE_UPDATE block verdict. ``None`` means "no usable
#: authority"; ``_PRESENCE_BLOCK_FAIL_CLOSED`` means the authority raised at
#: delivery time and every recipient must be withheld (fail closed).
_PRESENCE_BLOCK_UNSET = object()
_PRESENCE_BLOCK_FAIL_CLOSED = object()

#: Fan-out-supplied two-way block map for ``_live_dispatch_authorized``.
#: Without it the gate runs one uncached ``is_blocked_by_either`` query per
#: recipient for every frame carrying an actor.
_BLOCKED_MAP_UNSET = object()

#: Fan-out-supplied bulk ``channels.view`` verdict for
#: ``_live_dispatch_authorized``: a ``(servers, server_id, channel_id,
#: frozenset_of_allowed_user_ids)`` tuple resolved once per fan-out. Without
#: it the gate runs one pairwise ``get_channel`` verdict per recipient.
_CHANNEL_VIEW_UNSET = object()

#: Fan-out-supplied bulk guild-membership verdict for the channel-less arm
#: of ``_live_dispatch_authorized``: a ``(servers, server_id,
#: frozenset_of_member_user_ids)`` tuple resolved once per fan-out. Without
#: it the gate runs one pairwise ``get_server`` verdict per recipient.
_SERVER_MEMBER_UNSET = object()

#: Sentinel for ``_live_dispatch_authorized``'s fan-out-supplied frame type:
#: distinguishes "not supplied, derive from the event" from a supplied
#: ``None`` (a raw frame with no event type).
_FRAME_TYPE_UNSET = object()

#: Sentinel for the gate's fan-out-supplied invite channel id: distinguishes
#: "not supplied, derive from ``d`` per recipient" from a supplied ``None``
#: (invite frames without a channel scope).
_INVITE_CHANNEL_UNSET = object()

#: Sentinel for a bundle field whose authority resolution raised. Each gate
#: arm maps it to exactly the fallback it already applied when the same
#: resolution raised per recipient (fail-open LIVE fallback, or no pairwise
#: block verdict), so hoisting the resolution cannot change a verdict.
_AUTHZ_UNRESOLVED = object()

#: Sentinel for ``_live_blocked_by_map``'s pre-resolved checker parameter and
#: for a bundle's not-precomputed server-channel verdict.
_CHECKER_UNSET = object()
_BUNDLE_UNSET = object()

#: Sentinel for ``_live_invite_authorized``'s pre-resolved permission checker:
#: distinguishes "not supplied, resolve the servers authority here" from a
#: supplied ``None`` (the fan-out bundle resolved no usable checker, which
#: keeps the same fail-open fallback as a per-recipient resolution miss).
_HAS_PERMISSION_UNSET = object()

#: Sentinels for the pre-gate fan-out probes' bundle-supplied authorities:
#: distinguish "not supplied, resolve here" from a supplied ``None`` /
#: ``_AUTHZ_UNRESOLVED`` (the bundle's resolution miss, which keeps exactly
#: the per-recipient fallback that resolution produced before the hoist).
_RELATIONSHIPS_UNSET = object()
_FANOUT_SERVERS_UNSET = object()
_FANOUT_CHANNEL_EXISTS_UNSET = object()


# Owner-scoped fan-out used to issue one blocking ``HGET conn:<id>:info worker``
# per recipient (see ``_connection_owner_is_local``). A 200-socket event paid
# 200 sequential broker round trips before the first frame was sent. Resolve
# every recipient's owner in ONE script invocation instead; KEYS are prefixed
# by ValkeyClient.eval_lua exactly as the single-key hget path expects, and
# every info key carries the ``{conn}`` hash tag (CONNECTION_KEY_TAG in
# session.py) so Redis Cluster keeps the whole multi-key script in one slot. A
# missing hash yields a false value, which the caller maps to the existing
# at-least-once "unknown owner -> deliver locally" fallback.
_CONNECTION_OWNERS_LUA = """
local owners = {}
for i, key in ipairs(KEYS) do
    local worker = redis.call('HGET', key, 'worker')
    if worker then
        owners[i] = worker
    else
        owners[i] = false
    end
end
return owners
"""


# The LIVE fan-out gate re-checks EVERY recipient's current channel access
# (``_live_dispatch_authorized``). For a server channel that re-check opens with
# ``channel_exists(channel_id)`` -- a membership-agnostic ``SELECT 1`` whose
# answer is identical for every recipient of one event. Without a memo a
# 200-socket MESSAGE_CREATE fan-out issues 200 identical existence probes even
# though only the trailing ``get_channel(channel_id, user_id)`` view gate is
# viewer-specific. Memoize the invariant probe per (audience source, channel)
# for a short window so a burst pays one query; the per-user view gate and all
# fail-closed denial arms still run on every recipient. Bounded by the shared
# LRU primitive so a stream of distinct channel ids cannot grow it without
# limit, and TTL-bounded so a verdict can never linger across a long-lived
# worker. A raising probe is never cached -- it propagates to the existing
# fallback arm so an unavailable store cannot synthesize a grant or a denial.
_LIVE_CHANNEL_EXISTS_MAX_ENTRIES = 512
_LIVE_CHANNEL_EXISTS_MAX_BYTES = 64 * 1024
_LIVE_CHANNEL_EXISTS_TTL_SECONDS = 5.0

_live_channel_exists_cache = BoundedLRU(
    max_entries=_LIVE_CHANNEL_EXISTS_MAX_ENTRIES,
    max_bytes=_LIVE_CHANNEL_EXISTS_MAX_BYTES,
    ttl_seconds=_LIVE_CHANNEL_EXISTS_TTL_SECONDS,
)


def clear_live_dispatch_channel_exists_cache() -> None:
    """Drop all memoized live-dispatch channel-existence verdicts.

    Callers that replace the audience source (module re-setup, test fake) or
    that want an unconditional fresh probe can flush the small namespace.
    """
    _live_channel_exists_cache.clear()


def _live_channel_exists(servers: Any, channel_id: int) -> bool:
    """Membership-agnostic existence probe, memoized across one fan-out burst.

    ``servers`` participates in the key by identity so one audience source can
    never inherit another's verdict. Only successful verdicts are cached; an
    exception propagates to the caller's existing fail-closed fallback arm.
    """
    key = (id(servers), channel_id)
    cached = _live_channel_exists_cache.get(key)
    if cached is not None:
        return cached
    exists = bool(servers.channel_exists(channel_id))
    _live_channel_exists_cache.set(key, exists)
    return exists


def _is_server_channel_scope(servers: Any, channel_id: int) -> Optional[bool]:
    """Whether ``channel_id`` names a server channel (membership-agnostic).

    ``None`` means the authoritative source could not answer, so callers keep
    their existing fallback policy. A producer that omits ``Event.server_id``
    (``emit_poll_update`` is one) leaves a real server channel indistinguishable
    from a DM to the re-auth gates: ``is_participant`` answers True for every
    member of the channel's server regardless of ``channels.view``, so a viewer
    who lost view access would still pass the DM arm. The memoized,
    membership-agnostic existence probe disambiguates before that arm runs.
    """
    channel_exists = getattr(servers, "channel_exists", None) if servers else None
    if not callable(channel_exists):
        return None
    try:
        return bool(_live_channel_exists(servers, channel_id))
    except Exception:
        return None


#: ``SECURITY_ALERT`` actions that actually revoke the principal's sessions.
#: These events arrive from sibling workers over the trusted Valkey event bus
#: (never from a gateway client) and must therefore close the receiving
#: worker's local sockets server-side, not just push a client-side hint.
#: Informational security alerts (2FA enabled, API-token audit notices, ...)
#: are deliberately absent so they keep their normal hint-only behaviour.
_SESSION_REVOKING_ALERT_ACTIONS = frozenset(
    {"session_revoked", "password_change", "account_locked", "two_factor_disabled"}
)

#: Cap on session ids accepted from one remote revocation event. Bounds the
#: close loop against a buggy/compromised publishing worker; revocations of a
#: single user never legitimately touch this many sessions in one event.
_MAX_REMOTE_REVOCATION_SESSIONS = 256


def _coerce_envelope_scope_id(value: Any) -> Optional[int]:
    """Coerce one explicit envelope scope id; bools/invalid values -> None."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _canonical_decimal_id(value: Any) -> Optional[int]:
    """Canonical int form of a genuine int / decimal-string id, else ``None``.

    Accepts the string twin (``"9401"``) because peer-written shared
    gateway snapshots may carry the auth-session binding in string form
    (see ``SessionManager._decode_shared_session``) and the RESUME
    binding matcher already equates the twins. Rejects bools and floats
    instead of coercing them: ``int(True)`` is 1 and ``int(9401.9)`` is
    9401, so coercion on either side of an owner comparison can match a
    *different* owner's identity.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return int(value)
    if isinstance(value, str) and value.isdigit():
        try:
            return int(value)
        except (ValueError, TypeError):
            return None
    return None


def _cross_worker_revocation_target(
    event_type: str, event_data: Any
) -> Optional[tuple]:
    """Return ``(user_ids, session_ids)`` for a trusted remote revocation.

    ``None`` means the event is not a server-side revocation and must follow
    the ordinary fan-out path. A revocation is recognised only by:

    * the dedicated ``SECURITY_LOGOUT`` event type (an unambiguous logout
      signal), or
    * a ``SECURITY_ALERT`` whose ``action`` is a known session-revoking action
      or whose payload carries the explicit ``detail.revoke`` marker stamped by
      the authoritative revocation helpers.

    The target user is taken from ``d.user_id`` (present on every emitter),
    NOT from the router audience ``u``: an over-broad/malformed audience must
    never widen socket closure to a bystander. ``session_ids`` come from
    ``detail.session_ids`` and bound the closure to the exact revoked sessions,
    so a replayed event cannot close a socket established under a newer
    session id. An empty list means "close all of the user's sockets" (used for
    user-wide revocations that do not enumerate sessions).

    Cross-worker events can only be published by trusted workers through
    ``EventManager._publish_cross_worker``; there is no gateway/client path to
    the Valkey channel, so this signal cannot be forged by a client.
    """
    if not isinstance(event_data, dict):
        return None
    detail = event_data.get("detail")
    detail = detail if isinstance(detail, dict) else {}
    if event_type == "SECURITY_LOGOUT":
        is_revocation = True
    elif event_type == "SECURITY_ALERT":
        is_revocation = (
            event_data.get("action") in _SESSION_REVOKING_ALERT_ACTIONS
            or detail.get("revoke") is True
        )
    else:
        return None
    if not is_revocation:
        return None

    # Canonical owner parsing, mirroring ``close_user_connections`` /
    # ``close_session_connections`` downstream: int() coercion here would
    # truncate a float subject (42.9 -> user 42, 101.9 -> session 101) onto
    # a real owner before the dispatcher's bool/float rejection ever sees
    # it. Decimal-string twins (the form emitters publish) still parse.
    uid = _canonical_decimal_id(event_data.get("user_id"))
    if uid is None:
        # Fail safe: without an authoritative subject we must not close anyone.
        return None

    session_ids: List[int] = []
    raw_ids = detail.get("session_ids")
    if raw_ids is None:
        # Legacy publishers carried the bound at the top level; the
        # detail location is authoritative when present.
        raw_ids = event_data.get("session_ids")
    if raw_ids is not None and not isinstance(raw_ids, (list, tuple)):
        # Present-but-malformed session list (scalar int/str/float,
        # bool, dict, ...): the emitter tried to bound the revocation
        # to specific sessions but the bound cannot be parsed. Fail
        # closed (no server-side close) rather than widening this into
        # a user-wide close that also kills the user's still-valid
        # sessions -- the same rule as a non-empty list with no
        # canonical entry below. Absent/None (the user-wide emitters)
        # is not malformed and still falls through to ([uid], []).
        return None
    if isinstance(raw_ids, (list, tuple)):
        for raw in raw_ids[:_MAX_REMOTE_REVOCATION_SESSIONS]:
            sid = _canonical_decimal_id(raw)
            if sid is not None:
                session_ids.append(sid)
        if raw_ids and not session_ids:
            # The emitter enumerated sessions but none is a canonical id:
            # fail closed (ordinary fan-out, no server-side close) rather
            # than widening an empty result into a user-wide close.
            return None
    return [uid], session_ids


def _event_scope_from_data(event_data: Any) -> tuple:
    """Recover ``(server_id, channel_id)`` from a cross-worker event payload.

    The Valkey pub/sub envelope carries only ``t``/``d``/``u``/``sw``; the
    publishing worker's ``Event.server_id`` and ``Event.channel_id`` are
    dropped on serialization. Reconstructing an :class:`Event` with both
    fields unset makes the intent router classify every remote event as
    guild-scoped (``is_dm`` is false when both are ``None``), so a client
    holding ``GUILD_MESSAGES`` but not ``DIRECT_MESSAGES`` receives DM events
    emitted by a sibling worker -- the same frame is correctly withheld on
    the worker that created it. Payload builders put the authoritative scope
    under ``server_id``/``guild_id`` and ``channel_id``; restore it here so
    cross-worker and local dispatch apply identical intent gates.

    Values are coerced defensively: an unparseable scope is left unset rather
    than raising out of the pub/sub receive path. This is now a *fallback*:
    current publishers include the authoritative scope in the envelope's
    ``scope`` field (see ``EventManager._publish_cross_worker``), which the
    receiver prefers. Only legacy payloads without that field rely on this
    inference.
    """
    if not isinstance(event_data, dict):
        return None, None

    def _as_id(value: Any) -> Optional[int]:
        if value is None or isinstance(value, bool):
            return None
        try:
            return int(value)
        except (TypeError, ValueError, OverflowError):
            return None

    server_id = _as_id(event_data.get("server_id"))
    if server_id is None:
        # Typing and older payloads use the legacy ``guild_id`` alias.
        server_id = _as_id(event_data.get("guild_id"))
    channel_id = _as_id(event_data.get("channel_id"))
    return server_id, channel_id


def _raw_dispatch_scope(data: Any) -> Optional[tuple]:
    """Derive the ``(server_id, channel_id)`` scope of a raw DISPATCH frame.

    Only channel/conversation-scoped frames need a replay membership re-check;
    scope-less frames (HELLO, ACKs, status, ...) return ``None`` and keep the
    existing replay behaviour. ``conversation_id`` is the DM/ratchet alias for
    the channel scope.
    """
    if not isinstance(data, dict):
        return None
    server_id, channel_id = _event_scope_from_data(data)
    if channel_id is None:
        channel_id = _coerce_envelope_scope_id(data.get("conversation_id"))
    if channel_id is None:
        return None
    return server_id, channel_id


def _event_replay_scope(event: Event) -> Optional[tuple]:
    """Authoritative ``(server_id, channel_id)`` replay scope of an ``Event``.

    Prefer the routing fields on the :class:`Event` itself. Several production
    routes, however, build a private event WITHOUT setting ``server_id`` /
    ``channel_id`` and put the channel or conversation id only in ``d`` -- the
    reaction fan-out (``_dispatch_reaction_event``) and both read-receipt
    broadcasts are examples. Such a frame is just as private and must be
    re-checked on RESUME; omitting its marker made the replay path treat it as
    scope-less and deliver it unconditionally to a viewer who had since lost
    access. Falling back to the id fields in ``d`` closes that gap for every
    producer, existing and future. Returns ``None`` only for genuinely
    scope-less frames (READY, status, user-scoped alerts, ...) which carry no
    channel/conversation id at all.
    """
    server_id = event.server_id
    channel_id = event.channel_id
    if channel_id is None and isinstance(event.data, dict):
        server_id = _coerce_envelope_scope_id(event.data.get("server_id"))
        if server_id is None:
            server_id = _coerce_envelope_scope_id(event.data.get("guild_id"))
        channel_id = _coerce_envelope_scope_id(event.data.get("channel_id"))
        if channel_id is None:
            channel_id = _coerce_envelope_scope_id(event.data.get("conversation_id"))
    if channel_id is None:
        # A server-scoped frame with no channel id (INVITE_CREATE,
        # GUILD_ROLE_UPDATE, GUILD_BAN_ADD, ...) is private to that guild just
        # like a channel frame -- an INVITE_CREATE carries a live invite code,
        # a bearer credential. Without a scope marker RESUME replays the frame
        # even after the viewer was removed from the server. Stamp the server
        # id so the replay path re-checks CURRENT membership. Only genuinely
        # scope-less frames (READY, status, user alerts) keep replaying
        # unconditionally.
        sid = server_id
        if sid is None:
            sid = _replay_scope_id(event.server_id)
        if sid is not None:
            return sid, None
        return None
    return server_id, channel_id


def _live_dm_blocked(recipient_id: Optional[int], actor_id: Optional[int]) -> bool:
    """Whether a two-way block exists between a LIVE DM recipient and the actor.

    The router (``EventRouter._resolve_dm_participant_ids``) and the private
    channel emitters (``resolve_channel_event_recipients``) filter two-way
    blocks when they resolve a DM audience. That audience is a routing hint
    resolved (and often memoized) BEFORE the send, so a block established after
    resolution still let a just-blocked party receive the actor's private DM
    frame on an open socket: ``_live_dispatch_authorized`` re-checks current
    participation and channel view at the final choke point but had no block
    arm. Re-check the two-way relation here, mirroring the emit-side gate.

    Only a VERIFIED block withholds the frame. An unwired relationship module,
    a missing checker, or a raising lookup keeps the surrounding LIVE fallback
    policy (the producer's audience is trusted) rather than silencing every DM.
    """
    if not isinstance(recipient_id, int) or isinstance(recipient_id, bool):
        return False
    if not isinstance(actor_id, int) or isinstance(actor_id, bool):
        return False
    if recipient_id == actor_id:
        return False
    try:
        import src.api as api

        relationships = api.get_relationships() if api is not None else None
    except Exception:
        return False
    check = (
        getattr(relationships, "is_blocked_by_either", None)
        if relationships is not None
        else None
    )
    if not callable(check):
        return False
    try:
        return bool(check(recipient_id, actor_id))
    except Exception as e:
        logger.debug(
            f"Live dispatch DM block re-check failed for user {recipient_id}: {e}"
        )
        return False


def _live_fanout_block_map(
    actor_id: Optional[int],
    connections: List[Any],
    *,
    relationships: Any = _RELATIONSHIPS_UNSET,
) -> Any:
    """Resolve two-way block sets for a whole fan-out in one bulk read.

    ``_live_dm_blocked`` issues one uncached ``is_blocked_by_either`` query per
    recipient for every fan-out frame carrying an actor (message, typing,
    reaction, read-receipt, ...). The relation is pairwise, but the underlying
    block sets are per user: one bulk lookup for the actor and every distinct
    recipient answers every pair -- ``actor`` is blocked with ``recipient``
    when either appears in the other's two-way set. The relationship manager's
    bulk helper reads the same authoritative rows through the same cache keys
    (invalidated by block/unblock), so the verdict is exactly the pairwise one.

    A fan-out supplies the bundle-resolved relationships authority so its
    ``get_relationships()`` resolution runs once per fan-out (shared with
    the gate bundle) instead of once here and once there; a supplied
    ``None`` keeps the same ``_BLOCKED_MAP_UNSET`` fallback as a miss.

    Returns the mapping on success and ``_BLOCKED_MAP_UNSET`` when no bulk
    authority is available or its answer cannot be trusted (non-mapping,
    missing key, malformed values). The caller then keeps the existing
    per-recipient pairwise check, so a stub/legacy authority is never
    silently weakened.
    """
    if not isinstance(actor_id, int) or isinstance(actor_id, bool):
        return _BLOCKED_MAP_UNSET
    recipient_ids = {
        uid
        for conn in connections
        if isinstance((uid := getattr(conn, "user_id", None)), int)
        and not isinstance(uid, bool)
    }
    recipient_ids.discard(actor_id)
    if not recipient_ids:
        return _BLOCKED_MAP_UNSET
    if relationships is _RELATIONSHIPS_UNSET:
        try:
            import src.api as api

            relationships = api.get_relationships() if api is not None else None
        except Exception:
            return _BLOCKED_MAP_UNSET
    bulk = (
        getattr(relationships, "get_all_blocked_ids_bulk", None)
        if relationships is not None
        else None
    )
    if not callable(bulk):
        return _BLOCKED_MAP_UNSET
    requested = [actor_id, *sorted(recipient_ids)]
    try:
        resolved = bulk(requested)
    except Exception as e:
        logger.debug(f"Live fan-out bulk block re-check failed: {e}")
        return _BLOCKED_MAP_UNSET
    if not isinstance(resolved, Mapping):
        return _BLOCKED_MAP_UNSET
    for uid in requested:
        values = resolved.get(uid)
        if not isinstance(values, (list, tuple, set, frozenset)):
            return _BLOCKED_MAP_UNSET
        if any(type(value) is not int for value in values):
            return _BLOCKED_MAP_UNSET
    return resolved


def _live_fanout_channel_view_set(
    connections: List[Any],
    scope: Any,
    *,
    servers: Any,
    bulk_resolver: Any,
    get_channel: Any,
    channel_exists_verdict: Any,
    is_server_channel_verdict: Any = None,
    reverse_channel_lookup: Any = None,
) -> Any:
    """Resolve ``channels.view`` for a whole server-channel fan-out in one read.

    The live gate re-checks every recipient with ``get_channel(channel_id,
    user_id)`` -- a channel-row read plus membership plus a full permission
    snapshot per socket. For a server-channel fan-out (MESSAGE_CREATE and
    the raw-opcode fan-out share one ``(server_id, channel_id)`` scope) the
    servers manager's set-based resolver answers the identical per-user
    verdicts for the whole audience with a fixed number of bounded queries,
    so one call replaces N pairwise verdicts.

    The bulk answer is trusted only when the fan-out can prove it matches
    the pairwise gate exactly:

    * the scope names a concrete server channel and the fan-out's
      channel-existence verdict for THIS servers authority is conclusively
      ``True`` (a missing/false verdict keeps every existing fallback,
      including fail-open when the channel is gone). A scope that omits
      ``server_id`` (a producer that left ``Event.server_id`` unset) is
      admitted only when the bundle's conclusive ``is_server_channel``
      verdict is ``True`` AND the membership-agnostic reverse channel
      lookup returns the row whose ``id`` is exactly this channel id --
      a conversation-linked row for a different channel (an id collision
      ordered first by the reverse resolver) discards the verdict;
    * the resolver returns a collection of genuine ``int`` ids (anything
      else -- a mock's auto-created value, a bool laundered in as ``1`` --
      discards the verdict);
    * ONE live probe ``get_channel`` call for a bulk-allowed recipient
      returns a channel row for THIS server. That proves the channel row
      is live (not soft-deleted, which the bulk resolver does not consult)
      and belongs to the scope server, the two facts a bare bulk
      ``channels.view`` resolution cannot vouch for. A falsy, raising, or
      wrong-server probe discards the verdict.

    Any doubt returns ``_CHANNEL_VIEW_UNSET`` and the gate keeps its
    per-recipient pairwise ``get_channel`` path unchanged.
    """
    if not isinstance(scope, (list, tuple)) or len(scope) != 2:
        return _CHANNEL_VIEW_UNSET
    server_id = _replay_scope_id(scope[0])
    channel_id = _replay_scope_id(scope[1])
    if type(channel_id) is not int:
        return _CHANNEL_VIEW_UNSET
    if servers is None or servers is _AUTHZ_UNRESOLVED:
        return _CHANNEL_VIEW_UNSET
    if type(server_id) is int:
        if not (
            isinstance(channel_exists_verdict, tuple)
            and len(channel_exists_verdict) == 2
            and channel_exists_verdict[0] is servers
            and channel_exists_verdict[1] is True
        ):
            return _CHANNEL_VIEW_UNSET
    elif server_id is None:
        # The producer omitted the server id: the gate's twin arm reaches
        # its verdict via the conclusive is-server-channel probe, so only
        # that verdict plus an exact-id reverse lookup may substitute for
        # the explicit scope server. Anything else keeps pairwise calls.
        if is_server_channel_verdict is not True:
            return _CHANNEL_VIEW_UNSET
        if not callable(reverse_channel_lookup):
            return _CHANNEL_VIEW_UNSET
        try:
            row = reverse_channel_lookup(channel_id)
        except Exception as e:
            logger.debug(f"Live fan-out reverse channel lookup failed: {e}")
            return _CHANNEL_VIEW_UNSET
        if isinstance(row, Mapping):
            row_id = row.get("id")
            discovered_server_id = row.get("server_id")
        else:
            row_id = getattr(row, "id", None)
            discovered_server_id = getattr(row, "server_id", None)
        if type(row_id) is not int or row_id != channel_id:
            return _CHANNEL_VIEW_UNSET
        if type(discovered_server_id) is not int:
            return _CHANNEL_VIEW_UNSET
        server_id = discovered_server_id
    else:
        return _CHANNEL_VIEW_UNSET
    if not callable(bulk_resolver) or not callable(get_channel):
        return _CHANNEL_VIEW_UNSET
    recipient_ids = {
        uid
        for conn in connections
        if isinstance((uid := getattr(conn, "user_id", None)), int)
        and not isinstance(uid, bool)
    }
    if not recipient_ids:
        return _CHANNEL_VIEW_UNSET
    try:
        resolved = bulk_resolver(sorted(recipient_ids), server_id, channel_id)
    except Exception as e:
        logger.debug(f"Live fan-out bulk channel-view re-check failed: {e}")
        return _CHANNEL_VIEW_UNSET
    if not isinstance(resolved, (set, frozenset, list, tuple)):
        return _CHANNEL_VIEW_UNSET
    if any(type(uid) is not int for uid in resolved):
        return _CHANNEL_VIEW_UNSET
    allowed = frozenset(resolved) & recipient_ids
    if not allowed:
        return _CHANNEL_VIEW_UNSET
    try:
        probe = get_channel(channel_id, min(allowed))
    except Exception as e:
        logger.debug(f"Live fan-out channel-view probe failed: {e}")
        return _CHANNEL_VIEW_UNSET
    if not probe:
        return _CHANNEL_VIEW_UNSET
    probe_server_id = getattr(probe, "server_id", None)
    if type(probe_server_id) is not int or probe_server_id != server_id:
        return _CHANNEL_VIEW_UNSET
    return (servers, server_id, channel_id, allowed)


def _live_fanout_server_member_set(
    connections: List[Any],
    scope: Any,
    *,
    servers: Any,
    bulk_resolver: Any,
    get_server: Any,
) -> Any:
    """Resolve guild membership for a whole channel-less fan-out in one read.

    The live gate re-checks every recipient of a channel-less guild frame
    (INVITE_CREATE, GUILD_ROLE_UPDATE, GUILD_BAN_ADD, ...) with a pairwise
    ``get_server(server_id, user_id)`` verdict -- a membership probe plus a
    server-row read (with its member/channel/role counts) per socket. The
    servers manager's fresh-rows bulk resolver
    (``get_server_member_user_ids``) answers the identical membership
    verdict for the whole audience with one bounded ``IN`` query per chunk
    plus one server-liveness read. It is deliberately NOT the memoized
    roster list: that TTL could let a just-removed member keep receiving
    the frame inside the staleness window the live gate exists to close.

    Trusted only when the fan-out can prove parity with the pairwise gate:
    the scope is exactly ``(int server_id, None channel)``, the resolver
    returns a collection of genuine ``int`` ids, and ONE live
    ``get_server`` probe for a bulk-allowed recipient returns truthy --
    proving the server row is live (``deleted = 0``, which the membership
    rows alone cannot vouch for) and hydrates cleanly for this authority.
    Any doubt returns ``_SERVER_MEMBER_UNSET`` and the gate keeps its
    per-recipient pairwise path unchanged (including fail-open on a
    raising ``get_server``). Invite frames still run their per-recipient
    ``has_permission`` re-check after this verdict; membership is only
    the first half of that arm.
    """
    if not isinstance(scope, (list, tuple)) or len(scope) != 2:
        return _SERVER_MEMBER_UNSET
    server_id = _replay_scope_id(scope[0])
    channel_id = _replay_scope_id(scope[1])
    if type(server_id) is not int or channel_id is not None:
        return _SERVER_MEMBER_UNSET
    if servers is None or servers is _AUTHZ_UNRESOLVED:
        return _SERVER_MEMBER_UNSET
    if not callable(bulk_resolver) or not callable(get_server):
        return _SERVER_MEMBER_UNSET
    recipient_ids = {
        uid
        for conn in connections
        if isinstance((uid := getattr(conn, "user_id", None)), int)
        and not isinstance(uid, bool)
    }
    if not recipient_ids:
        return _SERVER_MEMBER_UNSET
    try:
        resolved = bulk_resolver(sorted(recipient_ids), server_id)
    except Exception as e:
        logger.debug(f"Live fan-out bulk server-member re-check failed: {e}")
        return _SERVER_MEMBER_UNSET
    if not isinstance(resolved, (set, frozenset, list, tuple)):
        return _SERVER_MEMBER_UNSET
    if any(type(uid) is not int for uid in resolved):
        return _SERVER_MEMBER_UNSET
    allowed = frozenset(resolved) & recipient_ids
    if not allowed:
        return _SERVER_MEMBER_UNSET
    try:
        probe = get_server(server_id, min(allowed))
    except Exception as e:
        logger.debug(f"Live fan-out server-member probe failed: {e}")
        return _SERVER_MEMBER_UNSET
    if not probe:
        return _SERVER_MEMBER_UNSET
    return (servers, server_id, allowed)


def _checker_blocked(
    checker: Any, recipient_id: Optional[int], actor_id: Optional[int]
) -> bool:
    """Pairwise two-way block verdict via a pre-resolved checker.

    ``checker`` is the fan-out-resolved ``is_blocked_by_either`` callable (or
    ``None`` when no usable authority exists). The type/self guards and the
    raising-checker fallback are byte-for-byte ``_live_dm_blocked``'s, minus
    its per-recipient ``import src.api`` + ``get_relationships()`` resolution:
    a fan-out resolves the authority ONCE (see ``_resolve_live_authz_bundle``)
    instead of once per socket.
    """
    if not isinstance(recipient_id, int) or isinstance(recipient_id, bool):
        return False
    if not isinstance(actor_id, int) or isinstance(actor_id, bool):
        return False
    if recipient_id == actor_id:
        return False
    if checker is None:
        return False
    try:
        return bool(checker(recipient_id, actor_id))
    except Exception as e:
        logger.debug(
            f"Live dispatch DM block re-check failed for user {recipient_id}: {e}"
        )
        return False


class _LiveAuthzBundle:
    """Fan-out-invariant authorizations for ``_live_dispatch_authorized``.

    The gate re-resolves the same authorities for EVERY recipient of one
    fan-out: ``import src.api`` + ``get_servers()`` / ``get_messaging()`` /
    ``get_relationships()``, attribute lookups for the bound methods, scope-id
    coercions, the frame-type name and (for the bulk-less fallback) the
    pairwise block checker. None of those vary per recipient -- only the
    viewer-specific verdict calls (``get_channel`` / ``is_participant`` /
    ``get_server`` / ``has_permission`` / pairwise block query) do. Resolving
    them once per fan-out and handing the bundle to the gate removes that
    repeated resolution from
    the hot loop (measured: the gate's per-recipient resolution dominated
    ``dispatch_event``'s own time on a 300-socket fan-out).

    Fallback semantics are preserved per field: a resolution that raises is
    recorded as ``_AUTHZ_UNRESOLVED`` (servers/messaging) or ``None``
    (checker), and each gate arm maps that to the exact fallback it applied
    when the same resolution raised per recipient. A bundle is built for one
    scope and only applied to that scope (``bundle.scope == scope`` guard).
    """

    __slots__ = (
        "scope",
        "server_id",
        "channel_id",
        "servers",
        "messaging",
        "get_channel",
        "is_participant",
        "get_server",
        "checker",
        "is_server_channel",
        "has_permission",
        "channel_exists",
        "get_channel_view_user_ids",
        "get_channel_by_conversation",
        "get_server_member_user_ids",
        "relationships",
    )

    def __init__(self, scope: Any) -> None:
        self.scope = scope
        self.server_id: Any = _AUTHZ_UNRESOLVED
        self.channel_id: Any = _AUTHZ_UNRESOLVED
        self.servers: Any = _AUTHZ_UNRESOLVED
        self.messaging: Any = _AUTHZ_UNRESOLVED
        self.get_channel: Any = None
        self.is_participant: Any = None
        self.get_server: Any = None
        self.checker: Any = None
        self.is_server_channel: Any = _BUNDLE_UNSET
        self.has_permission: Any = None
        self.channel_exists: Any = None
        self.get_channel_view_user_ids: Any = None
        self.get_channel_by_conversation: Any = None
        self.get_server_member_user_ids: Any = None
        # Raw relationships authority (or ``None`` on a resolution miss),
        # retained so the fan-out's pre-gate bulk-block / presence probes
        # consume this one resolution instead of resolving it again.
        self.relationships: Any = None


def _resolve_live_authz_bundle(scope: Any) -> _LiveAuthzBundle:
    """Resolve every fan-out-invariant gate input once (see the bundle)."""
    bundle = _LiveAuthzBundle(scope)
    if isinstance(scope, (list, tuple)) and len(scope) == 2:
        bundle.server_id = _replay_scope_id(scope[0])
        bundle.channel_id = _replay_scope_id(scope[1])
    api = None
    try:
        import src.api as api

        bundle.servers = api.get_servers()
    except Exception:
        bundle.servers = _AUTHZ_UNRESOLVED
    try:
        messaging = api.get_messaging() if api is not None else _AUTHZ_UNRESOLVED
    except Exception:
        messaging = _AUTHZ_UNRESOLVED
    bundle.messaging = messaging
    servers = bundle.servers
    if servers is not _AUTHZ_UNRESOLVED and servers:
        bundle.get_channel = getattr(servers, "get_channel", None)
        bundle.get_server = getattr(servers, "get_server", None)
        # Invite-frame permission checker and the membership-agnostic
        # existence probe are likewise fan-out invariant: resolving them
        # here keeps ``_live_invite_authorized`` and the server-channel arm
        # from re-running ``import src.api`` + ``get_servers()`` (and the
        # attribute lookup) for every recipient. ``None`` (missing) keeps
        # each arm's existing fail-open fallback.
        bundle.has_permission = getattr(servers, "has_permission", None)
        bundle.channel_exists = getattr(servers, "channel_exists", None)
        bundle.get_channel_view_user_ids = getattr(
            servers, "get_channel_view_user_ids", None
        )
        bundle.get_channel_by_conversation = getattr(
            servers, "get_channel_by_conversation", None
        )
        bundle.get_server_member_user_ids = getattr(
            servers, "get_server_member_user_ids", None
        )
    if messaging is not _AUTHZ_UNRESOLVED and messaging:
        bundle.is_participant = getattr(messaging, "is_participant", None)
    # Pairwise block checker, resolved once for the bulk-less fallback arm.
    # ``api`` is bound by the servers try above unless THAT import raised, in
    # which case ``_live_dm_blocked`` also failed closed-open per recipient.
    try:
        relationships = api.get_relationships() if api is not None else None
    except Exception:
        relationships = None
    checker = (
        getattr(relationships, "is_blocked_by_either", None)
        if relationships is not None
        else None
    )
    bundle.checker = checker if callable(checker) else None
    bundle.relationships = relationships
    # The membership-agnostic "is this a server channel" verdict is scope-
    # invariant; precompute it only for the arm that consults it (a scope
    # with no server id but a channel id).
    if (
        bundle.server_id is None
        and bundle.channel_id is not None
        and servers is not _AUTHZ_UNRESOLVED
    ):
        bundle.is_server_channel = _is_server_channel_scope(servers, bundle.channel_id)
    return bundle


def _live_blocked_by_map(
    blocked_map: Any,
    recipient_id: Optional[int],
    actor_id: Optional[int],
    checker: Any = _CHECKER_UNSET,
) -> bool:
    """Two-way block verdict for one recipient, from the fan-out bulk map.

    Falls back to the authoritative pairwise check whenever the batch cannot
    prove the pair (no map, or a missing key), preserving the established
    fail-open-on-unavailable-authority policy. ``recipient == actor`` is never
    a block, exactly as in ``_live_dm_blocked``. When the fan-out supplied a
    pre-resolved ``checker`` the fallback uses it directly instead of
    re-resolving the relationships authority per recipient.
    """
    if blocked_map is _BLOCKED_MAP_UNSET:
        if checker is _CHECKER_UNSET:
            return _live_dm_blocked(recipient_id, actor_id)
        return _checker_blocked(checker, recipient_id, actor_id)
    if not isinstance(recipient_id, int) or isinstance(recipient_id, bool):
        return False
    if not isinstance(actor_id, int) or isinstance(actor_id, bool):
        return False
    if recipient_id == actor_id:
        return False
    recipient_blocked = blocked_map.get(recipient_id)
    actor_blocked = blocked_map.get(actor_id)
    if recipient_blocked is None or actor_blocked is None:
        if checker is _CHECKER_UNSET:
            return _live_dm_blocked(recipient_id, actor_id)
        return _checker_blocked(checker, recipient_id, actor_id)
    return actor_id in recipient_blocked or recipient_id in actor_blocked


def _frame_event_type_name(event: Optional[Event]) -> Optional[str]:
    """Stable string event type of an Event (``None`` for raw frames)."""
    if event is None:
        return None
    etype = getattr(event, "event_type", None)
    return getattr(etype, "value", etype)


def _live_presence_blocked_ids(
    actor_id: Optional[int], *, relationships: Any = _RELATIONSHIPS_UNSET
) -> Any:
    """CURRENT block list of a PRESENCE_UPDATE actor at the delivery boundary.

    ``PRESENCE_UPDATE`` is a scope-less fan-out: its audience was filtered for
    blocks only when the snapshot was resolved, so a block established after
    that snapshot still delivered the actor's private ``custom_status`` on an
    open socket. Re-check the authoritative bulk ``get_all_blocked_ids`` view
    here and let the per-recipient gate enforce it.

    Returns ``None`` when there is no actor or no usable authority (the
    surrounding LIVE fallback policy, including the existing pairwise
    ``is_blocked_by_either`` gate, still applies); a ``frozenset`` of verified
    blocked ids on success; and ``_PRESENCE_BLOCK_FAIL_CLOSED`` when a wired
    authority raises, so every recipient is withheld rather than leaking a
    private presence frame through an unavailable block store.
    """
    if not isinstance(actor_id, int) or isinstance(actor_id, bool):
        return None
    if relationships is _RELATIONSHIPS_UNSET:
        try:
            import src.api as api

            relationships = api.get_relationships() if api is not None else None
        except Exception:
            return None
    if relationships is None:
        return None
    if getattr(relationships, "_setup_complete", True) is False:
        # Present but uninitialised: the optional relationships store is not
        # wired in this runtime, so there is no authoritative block list to
        # consult. That is "no usable authority" (the pairwise gate still
        # applies), not an unavailable store -- failing closed here would
        # withhold every presence frame in a deployment without the module.
        return None
    checker = getattr(relationships, "get_all_blocked_ids", None)
    if not callable(checker):
        return None
    try:
        blocked = checker(actor_id)
    except Exception as e:
        logger.debug(f"Live presence block re-check failed for user {actor_id}: {e}")
        return _PRESENCE_BLOCK_FAIL_CLOSED
    if not isinstance(blocked, (list, tuple, set, frozenset)):
        # An unusable answer cannot vouch for the audience; defer to the
        # pairwise two-way block gate instead of trusting malformed data.
        return None
    return frozenset(uid for uid in blocked if type(uid) is int)


#: Sentinel for ``_live_dispatch_authorized(thread_members=...)``: the caller
#: did not pre-resolve the private-thread roster, so the gate resolves it once
#: for its own connection. Explicit ``None`` means "not a private thread".
_THREAD_MEMBERS_UNSET = object()


def _private_thread_type(value: Any) -> bool:
    """True only for an explicitly private thread type (enum/str/int forms)."""
    if hasattr(value, "value"):
        value = value.value
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        return value.strip().lower() == "private"
    return False


def _live_private_thread_members(channel_id: Optional[int]) -> Optional[set]:
    """CURRENT private-thread roster at the live delivery boundary.

    ``get_channel`` verifies guild membership + ``channels.view`` only. It does
    not know about the separate ``thread_members`` table, so a channel-scoped
    private-thread frame carries a ``(guild_id, thread_id)`` scope whose live
    re-check omits the thread-membership permission dimension. A member removed
    from the thread after the audience snapshot but still present in the guild
    therefore kept receiving typing / read-receipt / reaction / poll frames.

    Returns the live member set for a private thread, ``None`` when no
    authoritative thread source can answer (the surrounding LIVE fallback
    policy), and an EMPTY set (fail closed) when the source says "private" but
    its roster lookup raises -- an unverifiable roster must never widen the
    audience.
    """
    if channel_id is None:
        return None
    try:
        from src.core import threads as _threads

        if not getattr(_threads, "_setup_complete", True):
            return None
        get_type = getattr(_threads, "get_thread_type_value", None)
        get_members = getattr(_threads, "get_thread_member_user_ids", None)
    except Exception:
        return None
    if not callable(get_type) or not callable(get_members):
        return None
    try:
        thread_type = get_type(channel_id)
    except Exception as e:
        logger.debug(f"Live thread-type probe failed for {channel_id}: {e}")
        return None
    if not _private_thread_type(thread_type):
        return None
    try:
        # ``callable()`` narrows the looked-up attribute to an untyped
        # callable, so the member ids it returns are asserted here.
        members = cast(Iterable[Any], get_members(channel_id) or [])
        return {uid for uid in members if type(uid) is int}
    except Exception as e:
        logger.debug(f"Live thread member re-auth failed for {channel_id}: {e}")
        return set()


#: Gateway frames whose audience is a permission-filtered SNAPSHOT that must be
#: re-checked LIVE at the delivery boundary. An invite code is a bearer
#: credential: anyone holding it can join the server. The emitters resolve the
#: audience from members with invites.create / invites.manage, but the frame is
#: channel-less and the LIVE gate's guild arm only re-checks current guild
#: membership. A member who stays in the guild but loses their invite grant
#: while the frame is queued would otherwise still receive the code on an open
#: socket. Only a VERIFIED denial withholds the frame; an unwired/raising
#: authority keeps the surrounding LIVE fallback policy.
_INVITE_PERMISSION_FRAMES = frozenset({"INVITE_CREATE", "INVITE_DELETE"})


def _live_invite_authorized(
    user_id: Optional[int],
    server_id: int,
    channel_id: Optional[int] = None,
    *,
    has_permission: Any = _HAS_PERMISSION_UNSET,
) -> bool:
    """Re-check an invite recipient's LIVE grant at the dispatch boundary.

    Mirrors the emit-side audience gate (``gateway_emit._invite_event_recipients``
    / ``_invite_delete_recipients``): a member is authorized when they hold
    ``invites.manage`` or ``invites.create`` (the latter scoped to the invite's
    channel when one is available). A verified denial (both checks return
    False) withholds the code. A missing authority or a raising lookup cannot
    prove a denial, so it defers to the producer's audience rather than
    silencing every invite frame.

    A fan-out supplies the bundle-resolved ``has_permission`` checker so the
    ``import src.api`` + ``get_servers()`` + attribute lookup run once per
    fan-out instead of once per recipient; a supplied ``None`` keeps the
    same fail-open fallback as a resolution miss. Direct callers omit it and
    resolve exactly as before. The per-viewer verdict calls still run.
    """
    if not isinstance(user_id, int) or isinstance(user_id, bool):
        return False
    if has_permission is _HAS_PERMISSION_UNSET:
        try:
            import src.api as api

            servers = api.get_servers() if api is not None else None
        except Exception:
            return True
        has_permission = getattr(servers, "has_permission", None) if servers else None
    if not callable(has_permission):
        return True
    try:
        if bool(has_permission(user_id, server_id, "invites.manage")):
            return True
    except Exception as e:
        logger.debug(f"Live invite manage re-auth failed for {user_id}: {e}")
        return True
    try:
        if bool(has_permission(user_id, server_id, "invites.create", channel_id)):
            return True
    except Exception as e:
        logger.debug(f"Live invite create re-auth failed for {user_id}: {e}")
        return True
    return False


class GatewayDispatcher:
    """Dispatches events to connected WebSocket clients."""

    # The serving event loop, shared by every dispatcher instance.
    #
    # set_event_loop() is called on the gateway's dispatcher when a websocket
    # connects, but events are emitted from whichever dispatcher the events
    # module holds, and now also from sync route handlers running in FastAPI's
    # threadpool (where asyncio.get_running_loop() raises). An instance that
    # never served a connection therefore had no loop and dropped the event
    # with "no running event loop"; the process-wide fallback below makes any
    # emitter find the loop the server is actually running on.
    _serving_loop: Optional[asyncio.AbstractEventLoop] = None

    def __init__(
        self,
        session_manager: SessionManager,
        events_module: Optional["EventManager"] = None,
        rate_limit_per_minute: int = 120,
    ):
        """
        Initialize the dispatcher.

        Args:
            session_manager: Session manager instance
            events_module: Events module for subscription
            rate_limit_per_minute: Max events per minute per connection
        """
        self._session_manager = session_manager
        self._events_module: Optional["EventManager"] = events_module
        self._rate_limit_per_minute = rate_limit_per_minute
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._lock = threading.Lock()
        # Observable back-pressure signal (C2): events dropped because a
        # connection exceeded its per-minute send budget. Exposed via
        # :meth:`get_rate_limit_metrics` instead of being silently
        # debug-dropped.
        self._rate_limited_events = 0
        # Shared fan-out rendering memo: an event's ``d`` payload is identical
        # for every recipient, so render it once per distinct payload instead
        # of once per connection. Per-connection caches (on Connection) cover
        # frames rendered outside a fan-out.
        self._render_cache = PayloadRenderCache()

    def get_render_cache_stats(self) -> Dict[str, int]:
        """Expose payload-render cache hit/miss counters for observability."""
        return self._render_cache.stats()

    def set_event_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        """Set the event loop for async dispatch.

        Also records it as the process-wide serving loop, so dispatchers that
        never see a connection can still schedule onto it.
        """
        self._loop = loop
        GatewayDispatcher._serving_loop = loop

    def get_rate_limit_metrics(self) -> Dict[str, int]:
        """Expose outbound back-pressure metrics for observability (C2).

        Returns the cumulative number of events dropped because a
        connection exceeded its per-minute rate budget, plus the
        configured budget itself.
        """
        with self._lock:
            return {
                "rate_limited_events": self._rate_limited_events,
                "rate_limit_per_minute": self._rate_limit_per_minute,
            }

    def on_event(self, event: Event, user_ids: List[int]) -> None:
        """
        Callback for event module subscription.

        Args:
            event: Event to dispatch
            user_ids: Target user IDs
        """
        # C7: prefer the current thread's running loop, then the captured
        # per-connection loop. asyncio.get_event_loop() outside a running loop
        # is deprecated on 3.12+ and the previous except-pass silently DROPPED
        # events whenever neither loop was available (e.g. startup ordering
        # before set_event_loop).
        loop: Optional[asyncio.AbstractEventLoop] = None
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            # Worker thread (sync route handler) or no loop bound to this
            # instance: fall back to the loop the server is serving on.
            loop = self._loop or _serving_loop()
        if loop is not None and not loop.is_closed():
            asyncio.run_coroutine_threadsafe(
                self.dispatch_event(event, user_ids),
                loop,
            )
            return
        logger.warning(
            f"GatewayDispatcher: no running event loop to dispatch "
            f"{event.event_type.value} to {len(user_ids)} users; event dropped"
        )

    def _connection_owner_is_local(self, connection: Any) -> bool:
        """True only when THIS worker owns ``connection`` (owner-scoped fan-out).

        A gateway event travels two lanes: the emitting worker's local fan-out
        and the shared cross-worker bus, which every other worker re-fans out
        to its own sockets. Selecting recipients purely from the process-local
        registry is unsafe when a socket appears in more than one worker's
        registry (cross-worker resume/hydration, or a lingering shadow of a
        connection whose owner moved): every worker holding that socket sends
        the same frame and one client receives the event more than once.

        The authoritative owner is read from the shared per-connection record
        written at registration time (``conn:<id>:info.worker`` -- the key the
        session manager maintains). Only the owning worker delivers locally;
        a sibling-owned socket is left to the bus replay. When the shared
        record has no owner (legacy socket, expired hash, broker unavailable,
        or a raising client) the gate falls back to local delivery, preserving
        at-least-once semantics instead of losing an event because ownership
        could not be proven.
        """
        local_worker = getattr(self._session_manager, "worker_id", None)
        connection_id = getattr(connection, "connection_id", None)
        if not local_worker or not connection_id:
            return True
        try:
            from src.core.database import get_valkey_client, valkey_available

            if not valkey_available():
                return True
            client = get_valkey_client()
            if client is None:
                return True
            owner = client.hget(connection_info_key(connection_id), "worker")
        except Exception:
            return True
        if isinstance(owner, bytes):
            try:
                owner = owner.decode("utf-8", "replace")
            except Exception:
                return True
        if not isinstance(owner, str) or not owner:
            return True
        return owner == local_worker

    def _filter_connections_owned_locally(self, connections: List[Any]) -> List[Any]:
        """Restrict a fan-out to sockets THIS worker owns, in one broker trip.

        ``dispatch_event`` used to call :meth:`_connection_owner_is_local` for
        every recipient, which serialized one Valkey ``HGET`` per socket. The
        owner hash is independent of the viewer, so one Lua script reads all
        ``conn:<id>:info`` hashes in a single round trip and preserves exactly
        the same verdicts: a known sibling owner is dropped, an unknown owner
        (missing hash, broker error, missing authority) falls back to local
        delivery so an event is never silently lost.

        Clients without scripting (test doubles, minimal brokers) and any
        malformed script reply fall back to the original per-connection path.
        """
        if not connections:
            return connections
        local_worker = getattr(self._session_manager, "worker_id", None)
        if not local_worker:
            return connections
        try:
            from src.core.database import get_valkey_client, valkey_available

            if not valkey_available():
                return connections
            client = get_valkey_client()
            if client is None:
                return connections
        except Exception:
            return connections

        eval_lua = getattr(client, "eval_lua", None)
        if not callable(eval_lua):
            return [c for c in connections if self._connection_owner_is_local(c)]

        connection_ids = [
            cid
            for cid in (getattr(conn, "connection_id", None) for conn in connections)
            if isinstance(cid, str) and cid
        ]
        if len(connection_ids) != len(connections):
            # Unidentifiable sockets keep the single-key fallback (which also
            # treats a missing id as locally owned).
            return [c for c in connections if self._connection_owner_is_local(c)]

        owners = None
        try:
            owners = eval_lua(
                _CONNECTION_OWNERS_LUA,
                [connection_info_key(cid) for cid in connection_ids],
            )
        except Exception as e:
            logger.debug(f"Batch connection-owner lookup failed: {e}")

        if not isinstance(owners, (list, tuple)) or len(owners) != len(connections):
            return [c for c in connections if self._connection_owner_is_local(c)]

        def _normalize(value: Any) -> Optional[str]:
            if isinstance(value, bytes):
                try:
                    value = value.decode("utf-8", "replace")
                except Exception:
                    return None
            return value if isinstance(value, str) and value else None

        return [
            conn
            for conn, owner in zip(connections, owners)
            if (_normalize(owner) or local_worker) == local_worker
        ]

    async def dispatch_event(
        self,
        event: Event,
        user_ids: List[int],
    ) -> int:
        """
        Dispatch an event to specified users.

        Args:
            event: Event to dispatch
            user_ids: Target user IDs

        Returns:
            Number of connections event was sent to
        """
        # SECURITY: explicit-audience callers may hand this boundary raw DB
        # projections (e.g. get_participant_ids() -> msg_participants.user_id
        # in the read-receipt routes). int() laundering of a malformed-but-
        # coercible value ("05"->5, 7.9->7, " 8 "->8, True->1) would admit a
        # recipient that never proved membership/view rights, leaking the
        # event to the wrong principal. type() also rejects bool; genuine
        # integer ids are preserved verbatim.
        user_ids = [uid for uid in user_ids if type(uid) is int]

        connections = self._session_manager.get_connections_for_users(user_ids)
        # OWNER-SCOPED FAN-OUT: the same event also goes out on the shared
        # bus. Deliver a locally listed socket only when the shared registry
        # says THIS worker owns it; a sibling-owned socket is delivered by
        # the owning worker's bus replay instead. An unknown owner falls back
        # to local delivery (at-least-once, never a silent loss).
        connections = self._filter_connections_owned_locally(connections)

        # Use DEBUG level for dispatch events to reduce log noise
        logger.debug(
            f"dispatch_event: {event.event_type.value} to {len(user_ids)} users, found {len(connections)} connections"
        )

        if not connections:
            logger.debug(f"No connections found for users: {user_ids[:5]}...")
            return 0

        sent_count = 0
        tasks = []
        # The event payload is byte-for-byte identical for every recipient.
        # Freeze its structural key once for the whole fan-out instead of once
        # per connection: the old path rebuilt the key inside every
        # ``render()`` call (O(payload) recursive walk x N recipients) even
        # though the cache then hit on that same key N-1 times.
        data_key = None

        # SECURITY: the producer's audience is a routing hint, not a durable
        # capability. Channel/conversation audiences are resolved (and often
        # memoized) before this send, so a viewer can lose `channels.view` / DM
        # participation between that resolution and the actual dispatch. RESUME
        # replay re-checks current access (``_replay_scope_authorized``); a LIVE
        # socket had no equivalent gate and still received the private frame
        # after being removed from the channel/conversation. Derive the
        # authoritative scope once and re-check every recipient below.
        live_scope = _event_replay_scope(event)
        # A private thread's channel scope omits the thread-membership
        # permission dimension (get_channel only checks the guild). Resolve the
        # invariant roster ONCE for the whole fan-out; the gate applies it per
        # recipient so a member removed after the audience snapshot is dropped.
        live_thread_members = (
            _live_private_thread_members(live_scope[1])
            if live_scope is not None and live_scope[1] is not None
            else None
        )
        # The actor (message author / typing sender / read-receipt owner) is
        # consumed by the LIVE DM gate's two-way block re-check. Derive once
        # for the whole fan-out; a missing/malformed id leaves that arm inert.
        live_actor_id = None
        if isinstance(event.data, dict):
            for _actor_key in ("author_id", "user_id", "actor_id"):
                live_actor_id = _coerce_envelope_scope_id(event.data.get(_actor_key))
                if live_actor_id is not None:
                    break
        frame_type = _frame_event_type_name(event)
        # Resolve the gate's fan-out-invariant inputs ONCE (authorities,
        # bound methods, pairwise checker, coerced scope ids, invite channel)
        # instead of per recipient inside ``_live_dispatch_authorized``. The
        # viewer-specific verdict calls still run per socket; only the
        # resolution is hoisted. Skipped when the gate cannot reach those
        # arms (no scope and no actor-driven block arm). A scoped fan-out
        # always needs the bundle, so resolve it FIRST here and let the
        # presence / channel-existence / bulk-block probes below consume
        # its authorities instead of resolving ``get_servers()`` /
        # ``get_relationships()`` a second time for the same fan-out.
        authz_bundle = None
        if live_scope is not None:
            authz_bundle = _resolve_live_authz_bundle(live_scope)
        # PRESENCE_UPDATE is a scope-less fan-out whose snapshot audience
        # filtered blocks only at resolution time. Re-check the actor's CURRENT
        # block list ONCE for the whole fan-out and hand the verdict to the
        # per-recipient gate, so a just-blocked party is withheld on every open
        # socket (fail closed when the wired authority raises).
        presence_blocked = _PRESENCE_BLOCK_UNSET
        if frame_type == "PRESENCE_UPDATE":
            presence_blocked = _live_presence_blocked_ids(
                live_actor_id,
                relationships=authz_bundle.relationships
                if authz_bundle is not None
                else _RELATIONSHIPS_UNSET,
            )
        if authz_bundle is None and (
            live_actor_id is not None
            and frame_type != "NOTIFICATION_UPDATE"
            and not (frame_type == "PRESENCE_UPDATE" and presence_blocked is not None)
        ):
            authz_bundle = _resolve_live_authz_bundle(live_scope)
        # The membership-agnostic channel-existence probe is identical for
        # every recipient. Resolve it once for the whole fan-out instead of
        # once per connection; the viewer-specific get_channel() re-check
        # below still runs for every socket.
        fanout_channel_exists = self._fanout_channel_exists_verdict(
            live_scope,
            servers=authz_bundle.servers
            if authz_bundle is not None
            else _FANOUT_SERVERS_UNSET,
            channel_exists=authz_bundle.channel_exists
            if authz_bundle is not None
            else _FANOUT_CHANNEL_EXISTS_UNSET,
        )
        # Two-way block sets for the WHOLE fan-out in one bulk read. The gate
        # otherwise runs an uncached ``is_blocked_by_either`` query per
        # recipient for every frame carrying an actor. Skipped when the gate
        # cannot reach that arm: NOTIFICATION_UPDATE never consults it, and a
        # PRESENCE_UPDATE with a conclusive bulk verdict already decided it.
        fanout_blocked = _BLOCKED_MAP_UNSET
        if not (
            frame_type == "NOTIFICATION_UPDATE"
            or (frame_type == "PRESENCE_UPDATE" and presence_blocked is not None)
        ):
            fanout_blocked = _live_fanout_block_map(
                live_actor_id,
                connections,
                relationships=authz_bundle.relationships
                if authz_bundle is not None
                else _RELATIONSHIPS_UNSET,
            )
        # Bulk channels.view verdict for the whole fan-out in one set-based
        # read, replacing one pairwise get_channel verdict per socket in
        # the gate's server-channel arm. Consumes only the bundle-resolved
        # authorities above (no second get_servers()); an untrusted bulk
        # answer leaves the sentinel in place and the gate keeps its
        # per-recipient pairwise call.
        fanout_channel_view = _CHANNEL_VIEW_UNSET
        if authz_bundle is not None:
            fanout_channel_view = _live_fanout_channel_view_set(
                connections,
                live_scope,
                servers=authz_bundle.servers,
                bulk_resolver=authz_bundle.get_channel_view_user_ids,
                get_channel=authz_bundle.get_channel,
                channel_exists_verdict=fanout_channel_exists,
                is_server_channel_verdict=authz_bundle.is_server_channel,
                reverse_channel_lookup=authz_bundle.get_channel_by_conversation,
            )
        fanout_server_members = _SERVER_MEMBER_UNSET
        if authz_bundle is not None:
            fanout_server_members = _live_fanout_server_member_set(
                connections,
                live_scope,
                servers=authz_bundle.servers,
                bulk_resolver=authz_bundle.get_server_member_user_ids,
                get_server=authz_bundle.get_server,
            )
        fanout_invite_channel: Any = _INVITE_CHANNEL_UNSET
        if frame_type in _INVITE_PERMISSION_FRAMES and isinstance(event.data, dict):
            _invite = event.data.get("invite")
            fanout_invite_channel = (
                _coerce_envelope_scope_id(_invite.get("channel_id"))
                if isinstance(_invite, dict)
                else None
            )

        for connection in connections:
            if not filter_event_by_intents(event, connection.intents):
                logger.debug(
                    f"Event filtered by intents for connection {getattr(connection, 'id', None)}"
                )
                continue

            if not self._live_dispatch_authorized(
                getattr(connection, "user_id", None),
                live_scope,
                live_actor_id,
                thread_members=live_thread_members,
                event=event,
                channel_exists_verdict=fanout_channel_exists,
                presence_blocked=presence_blocked,
                blocked_map=fanout_blocked,
                channel_view_verdict=fanout_channel_view,
                server_member_verdict=fanout_server_members,
                authz_bundle=authz_bundle,
                frame_type=frame_type,
                invite_channel=fanout_invite_channel,
            ):
                logger.debug(
                    f"Dropping live {event.event_type.value} for connection "
                    f"{connection.connection_id}: no longer authorized for its scope"
                )
                continue

            if not getattr(
                connection, "is_selftest", False
            ) and not connection.check_rate_limit(self._rate_limit_per_minute):
                # BACK-PRESSURE (C2): rate-limited sends are counted and
                # logged at WARNING (not silently debug-dropped) so
                # saturation is observable. The counter is exposed via
                # get_rate_limit_metrics() for /health-style dashboards.
                with self._lock:
                    self._rate_limited_events += 1
                    total_limited = self._rate_limited_events
                logger.warning(
                    f"Rate limited connection {connection.connection_id} "
                    f"(user={connection.user_id}); dropped "
                    f"{event.event_type.value} "
                    f"(total rate-limited drops: {total_limited})"
                )
                continue

            if data_key is None:
                data_key = freeze_payload(event.data)
            payload = self._build_dispatch_payload(
                connection,
                event,
                data_key=data_key,
                authz_scope=live_scope,
                replay_scope=live_scope,
            )
            # Batched sockets only enqueue their frame (no await), so send
            # them inline: gathering would wrap each in an asyncio.Task
            # (context copy + scheduling + done callback) that never
            # suspends. Only connections that write through immediately are
            # deferred to the gather below.
            queued = self._queue_frame_nowait(connection, payload)
            if queued is None:
                tasks.append(self._send_to_connection(connection, payload))
            elif queued:
                sent_count += 1

        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            sent_count += sum(1 for r in results if r is True)
            logger.debug(
                f"Dispatched {event.event_type} to {sent_count}/{len(tasks)} connections"
            )

        return sent_count

    async def dispatch_remote_event(
        self,
        event_type: str,
        event_data: Dict[str, Any],
        user_ids: List[int],
        *,
        scope=_SCOPE_UNSET,
    ) -> int:
        """Dispatch an event received from a sibling worker via Valkey pub/sub.

        Reconstructs an :class:`Event` from the serialized fields,
        then fans out to local connections exactly like
        :meth:`dispatch_event`.

        Args:
            event_type: Event type string (e.g. ``"MESSAGE_CREATE"``).
            event_data: Event payload dict.
            user_ids: Target user IDs (already filtered by the
                      publishing worker's EventRouter).
            scope: Optional ``(server_id, channel_id)`` carried explicitly in
                the pub/sub envelope. When present it is authoritative; the
                data-derived scope is only a fallback for legacy publishers
                that did not include an envelope scope.

        Returns:
            Number of local connections the event was sent to.
        """
        from src.core.events.types import EventType

        try:
            resolved_type = EventType(event_type)
        except ValueError:
            logger.debug(
                "Ignoring cross-worker event with unknown type: %s", event_type
            )
            return 0

        # SERVER-SIDE REVOCATION. The cross-worker SECURITY_* event used to be
        # only a client-side hint: a revoked user's already-open socket on THIS
        # worker stayed authenticated and usable. Close the local sockets for
        # the revoked subject on every worker that receives the event. This is
        # restricted to trusted revocation events (see
        # _cross_worker_revocation_target) so an informational security alert
        # keeps its normal fan-out; the close is idempotent and, when the
        # emitter supplies session ids, bound to those exact sessions so a
        # replay cannot close a socket created under a newer session id.
        revocation = _cross_worker_revocation_target(resolved_type.value, event_data)
        if revocation is not None:
            target_users, session_ids = revocation
            closed = 0
            reason = "Session revoked on sibling worker"
            for uid in target_users:
                if session_ids:
                    for sid in session_ids:
                        closed += await self.close_session_connections(
                            uid, sid, reason=reason
                        )
                else:
                    closed += await self.close_user_connections(uid, reason=reason)
            logger.info(
                "Closed %d local gateway connection(s) for cross-worker "
                "revocation of user %s (sessions=%s)",
                closed,
                target_users,
                session_ids or "all",
            )
            return closed

        # Restore the routing scope for the intent gate. Prefer the explicit
        # envelope scope: payload builders are NOT required to duplicate the
        # scope inside ``d``, so inferring it from data alone misclassifies a
        # guild event (no ``guild_id`` in d) as a DM, or a DM as a guild
        # event, applying the wrong intent and leaking to the wrong audience.
        #
        # A *present* but malformed scope is different from a legacy payload
        # that simply has no scope field. The latter legitimately falls back to
        # data inference (mixed-version workers). The former is untrustworthy:
        # its shape was tampered with or corrupted, so silently re-inferring
        # scope from attacker-influenced ``d`` would let a crafted envelope
        # pick a friendlier intent gate. Drop such events instead (fail closed).
        if scope is not _SCOPE_UNSET:
            if not (isinstance(scope, (list, tuple)) and len(scope) == 2):
                logger.warning(
                    "Ignoring cross-worker event %s with malformed scope", event_type
                )
                return 0
            server_id = _coerce_envelope_scope_id(scope[0])
            channel_id = _coerce_envelope_scope_id(scope[1])
        else:
            server_id, channel_id = _event_scope_from_data(event_data)
        event = Event(
            event_type=resolved_type,
            data=event_data,
            server_id=server_id,
            channel_id=channel_id,
        )
        return await self.dispatch_event(event, user_ids)

    async def dispatch_to_connection(
        self,
        connection: Connection,
        event: Event,
    ) -> bool:
        """
        Dispatch an event to a specific connection.

        Args:
            connection: Target connection
            event: Event to dispatch

        Returns:
            True if sent successfully
        """
        if not filter_event_by_intents(event, connection.intents):
            return False

        # Same authoritative per-dispatch gate as the fan-out path: a LIVE
        # socket must not receive a private channel/DM event after the viewer
        # lost access, even when this single-target helper is used.
        live_actor_id = None
        if isinstance(event.data, dict):
            for _actor_key in ("author_id", "user_id", "actor_id"):
                live_actor_id = _coerce_envelope_scope_id(event.data.get(_actor_key))
                if live_actor_id is not None:
                    break
        if not self._live_dispatch_authorized(
            getattr(connection, "user_id", None),
            _event_replay_scope(event),
            live_actor_id,
            event=event,
        ):
            return False

        payload = self._build_dispatch_payload(connection, event)
        return await self._send_to_connection(connection, payload)

    async def dispatch_raw(
        self,
        connection: Connection,
        opcode: GatewayOpcode,
        data: Optional[Any] = None,
        event_type: Optional[str] = None,
        *,
        data_key: Optional[Any] = None,
    ) -> bool:
        """
        Dispatch a raw gateway message.

        Args:
            connection: Target connection
            opcode: Gateway opcode
            data: Payload data
            event_type: Event type for DISPATCH opcode

        Returns:
            True if sent successfully
        """
        payload: Dict[str, Any] = {"op": int(opcode)}

        if opcode == GatewayOpcode.DISPATCH:
            payload["s"] = connection.increment_sequence()
            if event_type:
                payload["t"] = event_type
            # Central backstop (matches _build_dispatch_payload): a raw
            # DISPATCH frame bypasses Event construction, so stringify here
            # or a hand-built dict leaks a numeric snowflake to JS clients.
            # Cached: repeated raw DISPATCH frames (e.g. RATCHET_UPDATE
            # broadcasts) reuse the identical rendering.
            payload["d"] = self._render_cache.render(
                data or {}, stringify_snowflake_ids, key=data_key
            )

            if connection.session_id:
                # A raw DISPATCH frame (e.g. RATCHET_UPDATE) also carries
                # private conversation metadata. Stamp its scope so RESUME can
                # re-check membership before replaying it.
                scope = _raw_dispatch_scope(data)
                if scope is not None:
                    self._session_manager.record_event(
                        connection.session_id, payload, authz_scope=scope
                    )
                else:
                    self._session_manager.record_event(connection.session_id, payload)
        else:
            # Non-DISPATCH frames (VOICE_SPEAKING, VOICE_SDP_*, HELLO, ...)
            # carry ids too; stringify id keys so a future caller cannot
            # leak a numeric snowflake. Scalars (bool/None) pass through.
            payload["d"] = self._render_cache.render(
                data, stringify_snowflake_ids, key=data_key
            )

        return await self._send_to_connection(connection, payload)

    async def dispatch_raw_to_users(
        self,
        user_ids: List[int],
        opcode: GatewayOpcode,
        data: Optional[Any] = None,
    ) -> int:
        """Fan a raw (non-DISPATCH) frame out to every connection of ``user_ids``.

        ``dispatch_raw`` targets a single connection; an opcode frame that is
        peer-visible state (a voice speaking indicator) has no single target.
        Mirrors ``dispatch_event``'s connection lookup, rate-limit accounting
        and gather semantics. Intents are not consulted: they gate *events*
        (which carry an event type), and a raw frame carries none.

        Args:
            user_ids: Target user IDs
            opcode: Gateway opcode to send
            data: Payload data

        Returns:
            Number of connections the frame was sent to
        """
        # SECURITY: same fan-out boundary hardening as dispatch_event. Callers
        # may hand raw DB-sourced ids (e.g. voice recipient resolution); int()
        # laundering would admit a wrong principal to this opcode fan-out.
        # type() also rejects bool; genuine integer ids are preserved.
        target_ids = [uid for uid in user_ids if type(uid) is int]
        if not target_ids:
            return 0

        connections = self._session_manager.get_connections_for_users(target_ids)
        if not connections:
            return 0

        # LIVE choke-point re-check. This raw opcode fan-out (VOICE_SPEAKING
        # and the server-initiated VOICE_SDP_OFFER are the callers) resolves its
        # audience at emit time, and the speaking hot path memoizes that
        # audience once per frame. Every DISPATCH path re-checks each
        # recipient's CURRENT access in ``_live_dispatch_authorized`` before
        # sending; this path did not, so a member who lost ``channels.view``
        # (or DM participation / became blocked) between audience resolution
        # and this send still received the frame on an open socket. Derive the
        # frame's scope with the same helper used for replay recording and
        # apply the same final gate. Scope-less raw frames stay unaffected, and
        # an entirely unavailable authority keeps the surrounding LIVE
        # fallback policy (the producer's audience is trusted).
        live_scope = _raw_dispatch_scope(data)
        live_thread_members = (
            _live_private_thread_members(live_scope[1])
            if live_scope is not None and live_scope[1] is not None
            else None
        )
        live_actor_id = None
        if isinstance(data, dict):
            for _actor_key in ("user_id", "from_user_id", "actor_id"):
                live_actor_id = _coerce_envelope_scope_id(data.get(_actor_key))
                if live_actor_id is not None:
                    break

        # Resolve gate-invariant authorities once for the fan-out (see
        # ``dispatch_event``); the per-recipient verdict calls still run.
        authz_bundle = None
        if live_scope is not None or live_actor_id is not None:
            authz_bundle = _resolve_live_authz_bundle(live_scope)
        # Pre-gate probes, resolved ONCE here exactly as in
        # ``dispatch_event``: the membership-agnostic channel-existence
        # verdict and the whole-fan-out bulk block map. Without them the
        # gate fell back per recipient to the memoized existence probe and
        # to one uncached pairwise ``is_blocked_by_either`` query per
        # socket -- the speaking hot path paid that per frame. Both probes
        # consume the bundle authorities above, so no authority resolves
        # twice; an absent bundle (or a supplied unresolved miss) keeps
        # each probe's existing no-verdict fallback. Per-viewer
        # ``get_channel`` verdicts still run per socket below.
        fanout_channel_exists = self._fanout_channel_exists_verdict(
            live_scope,
            servers=authz_bundle.servers
            if authz_bundle is not None
            else _FANOUT_SERVERS_UNSET,
            channel_exists=authz_bundle.channel_exists
            if authz_bundle is not None
            else _FANOUT_CHANNEL_EXISTS_UNSET,
        )
        fanout_blocked = _BLOCKED_MAP_UNSET
        if live_actor_id is not None:
            fanout_blocked = _live_fanout_block_map(
                live_actor_id,
                connections,
                relationships=authz_bundle.relationships
                if authz_bundle is not None
                else _RELATIONSHIPS_UNSET,
            )
        # Bulk channels.view verdict, resolved once exactly as in
        # ``dispatch_event``; unset keeps the gate's per-socket pairwise
        # get_channel verdict below.
        fanout_channel_view = _CHANNEL_VIEW_UNSET
        if authz_bundle is not None:
            fanout_channel_view = _live_fanout_channel_view_set(
                connections,
                live_scope,
                servers=authz_bundle.servers,
                bulk_resolver=authz_bundle.get_channel_view_user_ids,
                get_channel=authz_bundle.get_channel,
                channel_exists_verdict=fanout_channel_exists,
                is_server_channel_verdict=authz_bundle.is_server_channel,
                reverse_channel_lookup=authz_bundle.get_channel_by_conversation,
            )
        fanout_server_members = _SERVER_MEMBER_UNSET
        if authz_bundle is not None:
            fanout_server_members = _live_fanout_server_member_set(
                connections,
                live_scope,
                servers=authz_bundle.servers,
                bulk_resolver=authz_bundle.get_server_member_user_ids,
                get_server=authz_bundle.get_server,
            )

        tasks = []
        sent_count = 0
        # One structural freeze for the whole fan-out (see dispatch_event).
        data_key = None
        # A non-DISPATCH opcode frame (voice speaking is the hot path) carries
        # no per-connection field: no sequence number, no event type. Build ONE
        # rendered envelope and share it across the whole fan-out, exactly as
        # broadcast_server_status does. The old path sent every recipient
        # through dispatch_raw, which built a fresh but byte-identical dict per
        # connection; each connection's identity-keyed serialization cache then
        # missed and json.dumps ran once per recipient. DISPATCH frames keep
        # their per-connection envelope -- their ``s`` sequence differs.
        shared_payload: Optional[Dict[str, Any]] = None
        for connection in connections:
            # Apply the SAME live choke point to every frame, scope-less ones
            # included. The verified two-way block re-check sits at the top of
            # ``_live_dispatch_authorized`` and covers any frame carrying an
            # actor; gating this call on ``live_scope is not None`` skipped it
            # entirely for a raw frame whose derived scope omits a channel,
            # so a just-blocked party kept receiving it on an open socket.
            # With no scope and no verified block the gate returns True, so
            # benign scope-less frames and the LIVE fallback policy are intact.
            if not self._live_dispatch_authorized(
                getattr(connection, "user_id", None),
                live_scope,
                live_actor_id,
                thread_members=live_thread_members,
                channel_exists_verdict=fanout_channel_exists,
                blocked_map=fanout_blocked,
                channel_view_verdict=fanout_channel_view,
                server_member_verdict=fanout_server_members,
                authz_bundle=authz_bundle,
                frame_type=None,
            ):
                logger.debug(
                    f"Dropping live raw opcode {int(opcode)} for connection "
                    f"{connection.connection_id}: no longer authorized for its scope"
                )
                continue
            if not getattr(
                connection, "is_selftest", False
            ) and not connection.check_rate_limit(self._rate_limit_per_minute):
                with self._lock:
                    self._rate_limited_events += 1
                logger.warning(
                    f"Rate limited connection {connection.connection_id} "
                    f"(user={connection.user_id}); dropped raw opcode {int(opcode)}"
                )
                continue
            if opcode == GatewayOpcode.DISPATCH:
                if data_key is None:
                    data_key = freeze_payload(data or {})
                tasks.append(
                    self.dispatch_raw(connection, opcode, data, data_key=data_key)
                )
                continue
            if shared_payload is None:
                data_key = freeze_payload(data)
                shared_payload = {
                    "op": int(opcode),
                    "d": self._render_cache.render(
                        data, stringify_snowflake_ids, key=data_key
                    ),
                }
            queued = self._queue_frame_nowait(connection, shared_payload)
            if queued is None:
                tasks.append(self._send_to_connection(connection, shared_payload))
            elif queued:
                sent_count += 1

        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            sent_count += sum(1 for r in results if r is True)
        return sent_count

    async def send_hello(self, connection: Connection) -> bool:
        """
        Send HELLO opcode to a new connection.

        Args:
            connection: Target connection

        Returns:
            True if sent successfully
        """
        return await self.dispatch_raw(
            connection,
            GatewayOpcode.HELLO,
            {"heartbeat_interval": self._session_manager.heartbeat_interval_ms},
        )

    async def send_heartbeat_ack(self, connection: Connection) -> bool:
        """
        Send HEARTBEAT_ACK opcode.

        Args:
            connection: Target connection

        Returns:
            True if sent successfully
        """
        sent = await self.dispatch_raw(connection, GatewayOpcode.HEARTBEAT_ACK)
        if sent:
            # Record only once the ACK was actually written (Agent 38 F7).
            connection.record_heartbeat_ack()
        return sent

    async def send_invalid_session(
        self,
        connection: Connection,
        resumable: bool = False,
    ) -> bool:
        """
        Send INVALID_SESSION opcode.

        Args:
            connection: Target connection
            resumable: Whether session can be resumed

        Returns:
            True if sent successfully
        """
        return await self.dispatch_raw(
            connection,
            GatewayOpcode.INVALID_SESSION,
            resumable,
        )

    async def send_reconnect(self, connection: Connection) -> bool:
        """
        Send RECONNECT opcode.

        Args:
            connection: Target connection

        Returns:
            True if sent successfully
        """
        return await self.dispatch_raw(connection, GatewayOpcode.RECONNECT)

    async def replay_events(
        self,
        connection: Connection,
        after_sequence: int,
    ) -> int:
        """
        Replay missed events after resume.

        Args:
            connection: Target connection
            after_sequence: Last sequence received by client

        Returns:
            Number of events replayed
        """
        if not connection.session_id:
            return 0

        events = self._session_manager.get_replay_events(
            connection.session_id,
            after_sequence,
        )
        # Stop at the sequence captured when the session was resumed. Frames
        # recorded after that point were fanned out live on this connection
        # (``resume_session`` seeds its sequence counter with the same mark),
        # so replaying them would put the identical ``s`` on the wire twice.
        # ``None`` for direct replay callers that never resumed.
        ceiling = getattr(connection, "resume_replay_ceiling", None)
        # Only a plain non-negative int may bound the window -- every other
        # consumer of a sequence mark (the client offset in
        # ``Session.get_replay_events``, the session watermark) requires
        # exactly that. The ceiling was compared against each frame's ``s``
        # unchecked: a string/list mark raised ``TypeError`` mid-replay,
        # ``True`` read as ``1`` and dropped missed frames, ``2.0`` was
        # coerced to ``2``, ``NaN``/``inf`` silently disabled the bound
        # (replaying frames already delivered live), and a negative mark
        # replayed nothing. A malformed ceiling is treated like the
        # ``None`` no-ceiling case, widening only to the bounded buffer
        # ``get_replay_events`` already returned.
        # ``type(...) is int``, not ``isinstance``: an int subclass (an
        # IntEnum, or a subclass overriding ``__lt__``/``__gt__``) passes
        # the isinstance guard yet its comparisons cannot be trusted --
        # a lying subclass silently disabled the bound and replayed
        # frames already delivered live. Only a plain int (``type`` is
        # exactly ``int``, which also excludes ``bool``) may bound the
        # window; every other mark takes the same no-ceiling fallback.
        if type(ceiling) is not int or ceiling < 0:
            ceiling = None

        count = 0
        # Per-replay memo of scope verdicts. One RESUME replays up to
        # ``max_replay_events`` buffered frames for ONE principal, and most
        # share a scope (a burst of MESSAGE_CREATEs in one channel); the
        # unmemoized loop re-ran the authoritative get_channel / get_server /
        # is_participant lookups once per frame. The verdict for a given
        # coerced ``(server_id, channel_id)`` scope is invariant within this
        # single replay call -- same user, same instant -- so cache it for
        # the duration of the call only. The dict is local (never shared
        # across connections, users or workers), bounded by the replay
        # buffer itself, and discarded on return, so a later RESUME always
        # re-checks against current membership. Denials are cached too:
        # fail-closed stays fail-closed for the whole burst.
        scope_cache: Dict[Tuple[Optional[int], Optional[int]], bool] = {}
        for event_payload in events:
            # A frame above the resume mark was already delivered live on this
            # connection; never replay it a second time.
            if ceiling is not None:
                event_sequence = event_payload.get("s")
                # Only a plain-int ``s`` can be proven at or below the
                # ceiling. An int subclass passes ``isinstance`` yet its
                # overridden comparisons can lie a live-delivered frame
                # back under the mark, and any other type cannot be
                # ordered against it at all -- withhold fail-closed
                # rather than replay what cannot be proven in-window.
                # (``Session.get_replay_events`` already drops malformed
                # ``s`` on the real path; this guards direct buffers.)
                if type(event_sequence) is not int or event_sequence > ceiling:
                    continue
            # Strip the private replay-scope marker before it can cross the
            # wire, and re-check the resuming principal's CURRENT access to
            # the event's channel/conversation. Membership/permission can be
            # revoked while the socket is gone; a frame recorded while the
            # viewer had access must not be delivered after they lost it.
            payload = dict(event_payload)
            scope = payload.pop(REPLAY_SCOPE_KEY, _MISSING)
            if scope is not _MISSING:
                # Key on the same coerced ids ``_replay_scope_authorized``
                # branches on, so spellings it treats identically ("7" vs 7,
                # True vs None) share one verdict instead of forking the
                # cache. Malformed shapes bypass the memo entirely and keep
                # the helper's fail-closed answer.
                if isinstance(scope, (list, tuple)) and len(scope) == 2:
                    scope_key = (
                        _replay_scope_id(scope[0]),
                        _replay_scope_id(scope[1]),
                    )
                    authorized = scope_cache.get(scope_key)
                    if authorized is None:
                        authorized = self._replay_scope_authorized(
                            connection.user_id, scope
                        )
                        scope_cache[scope_key] = authorized
                else:
                    authorized = self._replay_scope_authorized(
                        connection.user_id, scope
                    )
                if not authorized:
                    logger.debug(
                        f"Dropping replayed {payload.get('t')} for user "
                        f"{connection.user_id}: no longer authorized for its scope"
                    )
                    continue
            success = await self._send_to_connection(connection, payload)
            if success:
                count += 1

        return count

    @staticmethod
    def _replay_scope_authorized(user_id: Optional[int], scope: Any) -> bool:
        """Whether ``user_id`` may still receive an event recorded for ``scope``.

        ``scope`` is the ``[server_id, channel_id]`` pair stamped at dispatch.
        A server channel is re-checked with the same authoritative
        ``get_channel(channel_id, user_id)`` view gate used for live fan-out;
        a DM/conversation with ``is_participant``. Fail closed on every path:
        a missing module, a malformed scope, or a raising lookup withholds the
        private frame rather than risk delivering it to a former member.
        """
        if not isinstance(scope, (list, tuple)) or len(scope) != 2:
            return False
        server_id = _replay_scope_id(scope[0])
        channel_id = _replay_scope_id(scope[1])
        if channel_id is None:
            if server_id is None:
                # Truly scope-less frame: nothing to re-check.
                return True
            if not isinstance(user_id, int) or isinstance(user_id, bool):
                return False
            # Server-scoped frame with no channel id: re-check the viewer's
            # CURRENT guild membership. A member removed from the guild while
            # the socket was away must not receive buffered server frames --
            # INVITE_CREATE in particular carries a live invite code. Fail
            # closed when the authoritative source is absent or raises.
            try:
                import src.api as api
            except Exception:
                return False
            servers = api.get_servers()
            get_server = getattr(servers, "get_server", None) if servers else None
            if not callable(get_server):
                return False
            try:
                return bool(get_server(server_id, user_id))
            except Exception as e:
                logger.debug(f"Replay server re-auth failed for user {user_id}: {e}")
                return False
        if not isinstance(user_id, int) or isinstance(user_id, bool):
            return False

        try:
            import src.api as api
        except Exception:
            return False

        servers = api.get_servers()
        get_channel = getattr(servers, "get_channel", None) if servers else None

        if server_id is not None:
            if not callable(get_channel):
                return False
            try:
                return bool(get_channel(channel_id, user_id))
            except Exception as e:
                logger.debug(f"Replay channel re-auth failed for user {user_id}: {e}")
                return False

        # A frame recorded without ``server_id`` but addressing a real server
        # channel must use the authoritative channel-view gate on RESUME too.
        # The DM participant check below vouches for every member of the
        # channel's server, not for ``channels.view``.
        if _is_server_channel_scope(servers, channel_id) is True:
            if not callable(get_channel):
                return False
            try:
                return bool(get_channel(channel_id, user_id))
            except Exception as e:
                logger.debug(f"Replay channel re-auth failed for user {user_id}: {e}")
                return False

        # No explicit server scope: either a genuine DM conversation, or a
        # scope derived from ``d`` for a producer that omitted Event.server_id
        # (a server channel id can be present in ``d`` without a server id).
        # Re-check BOTH authoritative views so a removed DM participant *and*
        # a revoked channel viewer are both withheld. Fail closed when neither
        # source is wired or every lookup fails.
        messaging = api.get_messaging()
        is_participant = (
            getattr(messaging, "is_participant", None) if messaging else None
        )
        if not callable(get_channel) and not callable(is_participant):
            return False
        if callable(is_participant):
            try:
                if is_participant(channel_id, user_id):
                    return True
            except Exception as e:
                logger.debug(f"Replay DM re-auth failed for user {user_id}: {e}")
        if callable(get_channel):
            try:
                if get_channel(channel_id, user_id):
                    return True
            except Exception as e:
                logger.debug(f"Replay channel re-auth failed for user {user_id}: {e}")
        return False

    @staticmethod
    def _live_dispatch_authorized(
        user_id: Optional[int],
        scope: Optional[tuple],
        actor_id: Optional[int] = None,
        *,
        thread_members: Any = _THREAD_MEMBERS_UNSET,
        event: Optional[Event] = None,
        channel_exists_verdict: Any = _CHANNEL_EXISTS_UNSET,
        presence_blocked: Any = _PRESENCE_BLOCK_UNSET,
        blocked_map: Any = _BLOCKED_MAP_UNSET,
        channel_view_verdict: Any = _CHANNEL_VIEW_UNSET,
        server_member_verdict: Any = _SERVER_MEMBER_UNSET,
        authz_bundle: Any = None,
        frame_type: Any = _FRAME_TYPE_UNSET,
        invite_channel: Any = _INVITE_CHANNEL_UNSET,
    ) -> bool:
        """Authoritative per-dispatch re-check for a LIVE connection.

        Live counterpart of :meth:`_replay_scope_authorized`. The producer's
        ``user_ids`` audience is resolved (and often memoized) before the send,
        so a viewer kicked from a channel / DM between resolution and dispatch
        still received the private frame on their open socket -- a real
        cross-user leak, asymmetric with the RESUME path. Re-checking here, at
        the final choke point, closes it regardless of which producer supplied
        the audience.

        A verified denial withholds the frame: for a server channel the
        membership-agnostic ``channel_exists`` probe confirms the channel is
        real, then ``get_channel`` confirms the viewer can no longer see it;
        for a DM/conversation ``is_participant`` (or ``get_channel``) must
        positively confirm membership. When the authoritative source cannot be
        consulted at all (uninitialized module, raising lookup, no source
        wired), the frame falls back to the primary audience derivation at emit
        time rather than failing every channel-scoped event closed.
        Scope-less events (user alerts, READY, status, ...) skip the
        channel/DM arms; only a verified two-way block withholds them.

        ``channel_exists_verdict`` is an optional ``(audience_source, bool)``
        pair resolved once by a fan-out. The source identity is checked here
        so a replaced authority cannot inherit another source's verdict;
        without a matching pair the gate probes as before.
        """
        # PRESENCE_UPDATE is a scope-less fan-out whose snapshot audience was
        # block-filtered only at resolution time. The bulk block verdict is
        # resolved once per fan-out and enforced per recipient here: a verified
        # block (or an unavailable authority, fail closed) withholds the
        # actor's private presence frame from every open socket.
        _skip_pairwise_block = False
        # A fan-out supplies the frame type it already derived once; direct
        # callers derive it from the event exactly as before.
        _frame_type = (
            frame_type
            if frame_type is not _FRAME_TYPE_UNSET
            else _frame_event_type_name(event)
        )
        if _frame_type == "PRESENCE_UPDATE":
            verdict = presence_blocked
            if verdict is _PRESENCE_BLOCK_UNSET:
                verdict = _live_presence_blocked_ids(actor_id)
            if verdict is _PRESENCE_BLOCK_FAIL_CLOSED:
                return False
            if verdict is not None:
                if (
                    isinstance(user_id, int)
                    and not isinstance(user_id, bool)
                    and user_id in verdict
                ):
                    return False
                # A conclusive bulk verdict decides this arm; do not consult
                # the pairwise checker for the same frame.
                _skip_pairwise_block = True
        elif _frame_type == "NOTIFICATION_UPDATE":
            # Badge/alert frames are not actor-private snapshots: unlike
            # presence they carry no private payload gated on a live block
            # relation, so the optional block authority is not consulted.
            _skip_pairwise_block = True

        # A two-way block can be established after the producer resolved its
        # audience: the router and private-channel emitters filter blocks at
        # emit time, as do server-channel typing and presence targets. That
        # audience is a routing hint resolved (and often memoized) BEFORE the
        # send, so a just-blocked party could still receive the actor's frame
        # on an open socket. The block arm used to sit only in the DM branch,
        # below the early returns for scope-less and server-scoped frames, so
        # it never ran for those LIVE paths. Re-check verified blocks at the
        # very top of this choke point so every frame carrying an actor is
        # covered. An unwired/raising source keeps the surrounding LIVE
        # fallback policy.
        if not _skip_pairwise_block and _live_blocked_by_map(
            blocked_map,
            user_id,
            actor_id,
            checker=authz_bundle.checker
            if authz_bundle is not None
            else _CHECKER_UNSET,
        ):
            return False
        if scope is None:
            return True
        if not isinstance(scope, (list, tuple)) or len(scope) != 2:
            return False
        # Coerced ids are scope-invariant: a fan-out bundle carries them so
        # the gate does not re-coerce (try/int) the same pair per recipient.
        if (
            authz_bundle is not None
            and authz_bundle.scope == scope
            and authz_bundle.server_id is not _AUTHZ_UNRESOLVED
        ):
            server_id = authz_bundle.server_id
            channel_id = authz_bundle.channel_id
        else:
            server_id = _replay_scope_id(scope[0])
            channel_id = _replay_scope_id(scope[1])

        def _thread_ok() -> bool:
            """Per-recipient private-thread membership check at the final gate."""
            nonlocal thread_members
            if thread_members is _THREAD_MEMBERS_UNSET:
                thread_members = _live_private_thread_members(channel_id)
            if thread_members is None:
                return True
            return (
                isinstance(user_id, int)
                and not isinstance(user_id, bool)
                and user_id in thread_members
            )

        if channel_id is None:
            if server_id is None:
                # Genuinely scope-less frame (READY, status, user alerts).
                return True
            # Channel-less guild frame (INVITE_CREATE, GUILD_ROLE_UPDATE,
            # GUILD_BAN_ADD, ...). The producer's audience is a routing hint
            # resolved (and often memoized) before this send, so a member
            # removed from the guild while the frame was in flight still
            # received it on their open socket -- an invite code is a bearer
            # credential to rejoin. RESUME replay re-checks CURRENT guild
            # membership for these frames (``_replay_scope_authorized``); the
            # LIVE path had no equivalent gate. Mirror it here: a VERIFIED
            # denial (get_server says the viewer is no longer a member) withholds
            # the frame. As with every other arm of this LIVE gate, an authority
            # that cannot be consulted at all (uninitialized module, raising
            # lookup, no source wired) falls back to the producer's audience
            # rather than silencing every guild frame.
            if not isinstance(user_id, int) or isinstance(user_id, bool):
                return False
            if authz_bundle is not None:
                # Resolved once per fan-out; unresolved keeps the same
                # fail-open LIVE fallback as a raising per-recipient import.
                if authz_bundle.servers is _AUTHZ_UNRESOLVED:
                    return True
                get_server = authz_bundle.get_server
            else:
                try:
                    import src.api as api

                    servers = api.get_servers() if api is not None else None
                except Exception:
                    return True
                get_server = getattr(servers, "get_server", None) if servers else None
            # Fan-out bulk membership verdict for this arm: one fresh-rows
            # resolution plus one live get_server probe (see
            # ``_live_fanout_server_member_set``). Only a verdict resolved
            # from THIS bundle's authority for THIS server may decide it;
            # anything else keeps the pairwise call below. A bulk member
            # still runs the invite permission re-check further down.
            _bulk_members = None
            if authz_bundle is not None:
                _member_verdict = server_member_verdict
                if (
                    isinstance(_member_verdict, tuple)
                    and len(_member_verdict) == 3
                    and _member_verdict[0] is authz_bundle.servers
                    and type(_member_verdict[1]) is int
                    and _member_verdict[1] == server_id
                    and isinstance(_member_verdict[2], frozenset)
                ):
                    _bulk_members = _member_verdict[2]
            if _bulk_members is not None:
                if user_id not in _bulk_members:
                    return False
            elif not callable(get_server):
                return True
            else:
                try:
                    if not bool(get_server(server_id, user_id)):
                        return False
                except Exception as e:
                    logger.debug(
                        f"Live dispatch server re-auth failed for user {user_id}: {e}"
                    )
                    return True
            # Invite frames carry a live bearer code. Membership alone is not
            # enough: the emit-side audience was permission-filtered, so a
            # member whose invites.create / invites.manage grant was revoked
            # after that snapshot must not receive the code on an open socket.
            if event is not None:
                # ``_frame_type`` is this same derivation, hoisted by fan-outs.
                if _frame_type in _INVITE_PERMISSION_FRAMES:
                    chan = invite_channel
                    if chan is _INVITE_CHANNEL_UNSET:
                        chan = None
                        if isinstance(event.data, dict):
                            invite = event.data.get("invite")
                            if isinstance(invite, dict):
                                chan = _coerce_envelope_scope_id(
                                    invite.get("channel_id")
                                )
                    if not _live_invite_authorized(
                        user_id,
                        server_id,
                        chan,
                        has_permission=authz_bundle.has_permission
                        if authz_bundle is not None
                        else _HAS_PERMISSION_UNSET,
                    ):
                        return False
            return True
        if not isinstance(user_id, int) or isinstance(user_id, bool):
            return True

        if authz_bundle is not None:
            # Both resolutions happen once per fan-out; either raising keeps
            # the same fail-open fallback as the combined try below.
            if (
                authz_bundle.servers is _AUTHZ_UNRESOLVED
                or authz_bundle.messaging is _AUTHZ_UNRESOLVED
            ):
                return True
            servers = authz_bundle.servers
            get_channel = authz_bundle.get_channel
            is_participant = authz_bundle.is_participant
        else:
            try:
                import src.api as api

                servers = api.get_servers()
                messaging = api.get_messaging()
            except Exception:
                return True

            get_channel = getattr(servers, "get_channel", None) if servers else None
            is_participant = (
                getattr(messaging, "is_participant", None) if messaging else None
            )
        if not callable(get_channel) and not callable(is_participant):
            return True

        # A producer that omitted ``Event.server_id`` (POLL_UPDATE, reaction
        # and read-receipt routes, ...) leaves a real server channel
        # indistinguishable from a DM here. ``is_participant`` vouches for
        # every member of the channel's server, NOT for ``channels.view``, so
        # the DM arm below would grant a viewer who had since lost view access.
        # Probe membership-agnostically first and use the authoritative
        # channel-view gate for server channels. Fail open only when the gate
        # itself is unavailable, matching the surrounding fallback policy.
        _scope_is_server_channel = None
        if server_id is None:
            # Only this arm consults the verdict; probing it unconditionally
            # would add a (never-cached-on-failure) existence query to every
            # server-scoped call.
            _scope_is_server_channel = (
                authz_bundle.is_server_channel
                if (
                    authz_bundle is not None
                    and authz_bundle.scope == scope
                    and authz_bundle.is_server_channel is not _BUNDLE_UNSET
                )
                else _is_server_channel_scope(servers, channel_id)
            )
        if server_id is None and _scope_is_server_channel is True:
            if not callable(get_channel):
                return True
            # Fan-out bulk verdict for this arm too: the verdict's server
            # id is the one the fan-out discovered via the exact-id reverse
            # lookup (the scope itself carries none), so match on authority
            # identity and channel only. A mismatched/absent verdict keeps
            # the pairwise call below.
            view_verdict = channel_view_verdict
            if (
                isinstance(view_verdict, tuple)
                and len(view_verdict) == 4
                and view_verdict[0] is servers
                and type(view_verdict[1]) is int
                and view_verdict[2] == channel_id
                and isinstance(view_verdict[3], frozenset)
            ):
                if user_id not in view_verdict[3]:
                    return False
                return _thread_ok()
            try:
                allowed = bool(get_channel(channel_id, user_id))
            except Exception as e:
                logger.debug(
                    f"Live dispatch server-channel re-auth failed for user {user_id}: {e}"
                )
                return True
            if not allowed:
                return False
            return _thread_ok()

        if server_id is not None and callable(get_channel):
            # A membership-agnostic existence probe distinguishes "no such
            # channel / source unavailable" from "channel exists but this
            # viewer lost access". Only the latter is a verified denial.
            channel_exists = (
                authz_bundle.channel_exists
                if authz_bundle is not None
                else getattr(servers, "channel_exists", None)
            )
            if callable(channel_exists):
                # Prefer the fan-out's pre-resolved verdict when it belongs to
                # this authority source; it is identical for every recipient.
                # Otherwise fall back to the memoized recipient-invariant
                # probe, so a burst of single-target calls also pays one
                # SELECT 1. The per-user get_channel() view gate below still
                # runs for every socket; a raising fallback is never cached
                # and keeps the existing fallback policy.
                verdict = channel_exists_verdict
                if not (
                    isinstance(verdict, tuple)
                    and len(verdict) == 2
                    and verdict[0] is servers
                ):
                    try:
                        verdict = (servers, _live_channel_exists(servers, channel_id))
                    except Exception:
                        return True
                if not verdict[1]:
                    return True
            # Fan-out bulk verdict: one set-based channels.view resolution
            # replaces the pairwise get_channel call for every recipient.
            # The fan-out supplies it only after a conclusive existence
            # verdict and a live-channel probe (see
            # ``_live_fanout_channel_view_set``); the authority/scope match
            # here keeps a replaced source or a different scope from
            # inheriting it. Anything else keeps the pairwise call below.
            view_verdict = channel_view_verdict
            if (
                isinstance(view_verdict, tuple)
                and len(view_verdict) == 4
                and view_verdict[0] is servers
                and view_verdict[1] == server_id
                and view_verdict[2] == channel_id
                and isinstance(view_verdict[3], frozenset)
            ):
                if user_id not in view_verdict[3]:
                    return False
                return _thread_ok()
            try:
                allowed = bool(get_channel(channel_id, user_id))
            except Exception as e:
                logger.debug(
                    f"Live dispatch channel re-auth failed for user {user_id}: {e}"
                )
                return True
            if not allowed:
                return False
            return _thread_ok()

        # DM / payload-derived scope: accept only on a positive verdict.
        # (The verified two-way block re-check now runs at the top of this
        # gate for every scope; see above.)
        # Track whether any authoritative source actually returned a verdict so
        # an entirely unavailable source does not fail every event closed.
        verified = False
        if callable(is_participant):
            try:
                allowed = is_participant(channel_id, user_id)
                verified = True
                if allowed:
                    return True
            except Exception as e:
                logger.debug(f"Live dispatch DM re-auth failed for user {user_id}: {e}")
        if callable(get_channel):
            try:
                allowed = get_channel(channel_id, user_id)
                verified = True
                if allowed:
                    return True
            except Exception as e:
                logger.debug(
                    f"Live dispatch channel re-auth failed for user {user_id}: {e}"
                )
        return False if verified else True

    @staticmethod
    def _fanout_channel_exists_verdict(
        scope: Optional[tuple],
        *,
        servers: Any = _FANOUT_SERVERS_UNSET,
        channel_exists: Any = _FANOUT_CHANNEL_EXISTS_UNSET,
    ) -> Any:
        """Resolve the invariant channel-existence probe once per fan-out.

        ``_live_dispatch_authorized`` used to call
        ``servers.channel_exists(channel_id)`` for EVERY recipient of a
        server-channel event. That probe is membership-agnostic: a
        200-socket MESSAGE_CREATE fan-out issued 200 identical queries.
        Resolve it once here and hand the verdict to the gate. The
        viewer-specific ``get_channel`` re-check still runs per socket, so
        a viewer who lost access is still withheld. A missing authority,
        a missing probe, or a raising probe leaves the sentinel in place so
        the gate keeps its existing per-recipient fallback policy. A fan-out
        supplies the bundle-resolved ``servers`` / ``channel_exists`` so
        this probe shares the bundle's one ``get_servers()`` resolution
        instead of resolving the authority a second time.
        """
        if not isinstance(scope, (list, tuple)) or len(scope) != 2:
            return _CHANNEL_EXISTS_UNSET
        server_id = _replay_scope_id(scope[0])
        channel_id = _replay_scope_id(scope[1])
        if server_id is None or channel_id is None:
            return _CHANNEL_EXISTS_UNSET
        if servers is _FANOUT_SERVERS_UNSET:
            try:
                import src.api as api

                servers = api.get_servers()
            except Exception:
                return _CHANNEL_EXISTS_UNSET
        elif servers is _AUTHZ_UNRESOLVED:
            # The bundle's ``get_servers()`` already raised once for this
            # fan-out; keep the same no-verdict fallback without re-resolving.
            return _CHANNEL_EXISTS_UNSET
        if channel_exists is _FANOUT_CHANNEL_EXISTS_UNSET:
            channel_exists = (
                getattr(servers, "channel_exists", None) if servers else None
            )
        if not callable(channel_exists):
            return _CHANNEL_EXISTS_UNSET
        try:
            return (servers, bool(channel_exists(channel_id)))
        except Exception as e:
            logger.debug(f"Live dispatch channel existence probe failed: {e}")
            return _CHANNEL_EXISTS_UNSET

    def _build_dispatch_payload(
        self,
        connection: Connection,
        event: Event,
        *,
        data_key: Optional[Any] = None,
        authz_scope: Any = _AUTHZ_SCOPE_UNSET,
        replay_scope: Any = _REPLAY_SCOPE_UNSET,
    ) -> Dict[str, Any]:
        """Build a DISPATCH payload from an event.

        ``data_key`` is the fan-out's pre-frozen structural key. Single-target
        callers leave it unset and the cache computes it as before.

        ``authz_scope`` is the authoritative scope already derived once for a
        fan-out. Passing it lets the replay marker be stamped without
        re-deriving the scope for every recipient. Single-target callers leave
        it unset and the scope is derived from the event as before.

        ``replay_scope`` is the equivalent fan-out-supplied replay verdict used
        by the other hoisting callers; ``None`` is a legitimate scope-less
        verdict, so it gets its own ``_REPLAY_SCOPE_UNSET`` sentinel. Whichever
        scope a caller supplies is stamped as-is; otherwise it is derived from
        the event as before.
        """
        seq = connection.increment_sequence()
        payload = {
            "op": int(GatewayOpcode.DISPATCH),
            "t": event.event_type.value,
            "s": seq,
            # Central backstop: every id that crosses the wire is a decimal
            # string, regardless of how the event was built. Rendered through
            # the shared cache: a presence/type event fanned out to N
            # connections is stringified once, not N times. The key is shared
            # across the fan-out so the recursive freeze runs once as well.
            "d": self._render_cache.render(
                event.data, stringify_snowflake_ids, key=data_key
            ),
        }

        if connection.session_id:
            # Record the authoritative routing scope alongside the frame so a
            # RESUME can re-check the viewer's *current* channel/DM visibility
            # before replaying this private event. Without it a user who lost
            # access while disconnected would still receive the queued frame.
            # Deriving the scope from ``d`` when the producer omitted the
            # Event routing fields is essential: the reaction and read-receipt
            # routes do exactly that, and their private frames were previously
            # recorded unscoped (so RESUME replayed them without any re-check).
            if replay_scope is not _REPLAY_SCOPE_UNSET:
                # A fan-out supplies the viewer-independent verdict directly;
                # derive it here only when neither caller supplied one.
                scope = replay_scope
            elif authz_scope is _AUTHZ_SCOPE_UNSET:
                scope = _event_replay_scope(event)
            else:
                scope = authz_scope
            self._session_manager.record_event(
                connection.session_id,
                payload,
                authz_scope=scope,
            )

        return payload

    def _queue_frame_nowait(
        self,
        connection: Connection,
        payload: Dict[str, Any],
    ) -> Optional[bool]:
        """Enqueue ``payload`` when the connection is batching, without a task.

        Returns the batcher verdict, or ``None`` when the connection writes
        through immediately and the caller must defer to
        ``_send_to_connection``/``asyncio.gather`` instead. A raising enqueue is
        reported as a failed send, exactly as ``_send_to_connection`` would.
        """
        nowait = getattr(connection, "send_json_nowait", None)
        if nowait is None:
            # Duck-typed connection (tests, embedded transports): keep the
            # gather path that only requires ``send_json``.
            return None
        try:
            return nowait(payload)
        except Exception as e:
            logger.debug(
                f"Failed to queue to connection {connection.connection_id}: {e}"
            )
            return False

    async def _send_to_connection(
        self,
        connection: Connection,
        payload: Dict[str, Any],
    ) -> bool:
        """Send a payload to a connection."""
        try:
            return await connection.send_json(payload)
        except Exception as e:
            logger.debug(
                f"Failed to send to connection {connection.connection_id}: {e}"
            )
            return False

    def _resolve_server_member_ids(self, server_id: int) -> set:
        """Resolve the user ids that are members of ``server_id``.

        Returns an empty set when membership cannot be determined (no
        servers module wired, or the lookup failed) so callers fail closed
        instead of over-broadcasting.
        """
        try:
            from src.api.websocket import get_servers_module

            servers_module = get_servers_module()
        except Exception as e:
            logger.warning(
                f"GatewayDispatcher: servers module unavailable while resolving "
                f"members of server {server_id}: {e}"
            )
            return set()
        if not servers_module:
            logger.warning(
                f"GatewayDispatcher: no servers module wired; refusing to "
                f"resolve members of server {server_id}"
            )
            return set()
        try:
            # SECURITY: a live roster value vouches for a member only while it
            # is a genuine integer id. Coercing a malformed value with int()
            # (e.g. "05"->5, True->1, 5.9->5) would admit a non-member to the
            # broadcast allow set. Fail closed: only exact int ids from the
            # authoritative projection may enter the audience.
            return {
                uid
                for uid in servers_module.get_member_user_ids(server_id)
                if type(uid) is int
            }
        except Exception as e:
            logger.warning(
                f"GatewayDispatcher: failed to list members of server {server_id}: {e}"
            )
            return set()

    async def broadcast_to_server(
        self,
        server_id: int,
        event: Event,
        exclude_user_ids: Optional[List[int]] = None,
    ) -> int:
        """
        Broadcast an event to all members of a server.

        SECURITY: this previously fanned out to EVERY connected authenticated
        user regardless of membership, despite its name and docstring, so any
        server-scoped event pushed through it leaked to non-members. Recipients
        are now resolved through the servers module and the broadcast fails
        closed (sends nothing) when membership cannot be determined.

        Args:
            server_id: Server ID
            event: Event to broadcast
            exclude_user_ids: Users to exclude

        Returns:
            Number of connections event was sent to
        """
        exclude_set: set[int] = set(exclude_user_ids or [])
        sent_count = 0
        tasks = []

        member_ids = self._resolve_server_member_ids(server_id)
        target_ids = [uid for uid in member_ids if uid not in exclude_set]
        if not target_ids:
            logger.debug(
                f"GatewayDispatcher: no deliverable members for server "
                f"{server_id}; dropping {event.event_type.value}"
            )
            return 0

        connections = self._session_manager.get_connections_for_users(target_ids)
        # The event's ``d`` payload is byte-for-byte identical for every member
        # of the fan-out. Freeze its structural key once here rather than once
        # per recipient inside ``PayloadRenderCache.render``: without this, a
        # broadcast to N member connections paid the recursive O(payload) walk
        # N times even though the cache hit on that same key N-1 times. This
        # mirrors the hoist already done in ``dispatch_event`` and
        # ``dispatch_raw_to_users``; this path was the last identical-payload
        # fan-out still rebuilding the key per recipient.
        data_key = freeze_payload(event.data)
        # The replay verdict is derived from the event alone (identical for
        # every member), so resolve it once instead of once per recipient.
        replay_scope = _event_replay_scope(event)
        # One gate-bundle resolution for the whole broadcast (see
        # ``dispatch_event``) instead of one authority resolution per socket.
        broadcast_scope = (server_id, None)
        authz_bundle = _resolve_live_authz_bundle(broadcast_scope)
        # Bulk guild-membership verdict for the whole broadcast in one
        # fresh-rows read, trusted only after one live get_server probe
        # (see ``_live_fanout_server_member_set``), exactly as in
        # ``dispatch_event`` / ``dispatch_raw_to_users``. Without it this
        # channel-less arm was the last fan-out still paying one pairwise
        # get_server verdict per socket; any doubt leaves the sentinel in
        # place and the gate keeps its per-recipient pairwise call.
        fanout_server_members = _SERVER_MEMBER_UNSET
        if authz_bundle is not None:
            fanout_server_members = _live_fanout_server_member_set(
                connections,
                broadcast_scope,
                servers=authz_bundle.servers,
                bulk_resolver=authz_bundle.get_server_member_user_ids,
                get_server=authz_bundle.get_server,
            )
        for conn in connections:
            if not conn.is_authenticated:
                continue
            # conn.user_id is guaranteed to be non-None by is_authenticated
            if conn.user_id is not None and conn.user_id in exclude_set:
                continue
            if not filter_event_by_intents(event, conn.intents):
                continue
            # LIVE choke-point re-check. The member ids resolved above are a
            # routing snapshot: a member removed from the guild after that
            # lookup still received this private server-scoped frame on an
            # open socket. Every other private LIVE fan-out re-checks the
            # recipient here; use the channel-less guild scope so CURRENT
            # membership is verified per connection. A verified removal
            # withholds the frame; an authority that cannot be consulted
            # keeps the established LIVE fallback policy.
            if not self._live_dispatch_authorized(
                getattr(conn, "user_id", None),
                broadcast_scope,
                server_member_verdict=fanout_server_members,
                authz_bundle=authz_bundle,
            ):
                logger.debug(
                    f"Dropping live server broadcast for connection "
                    f"{conn.connection_id}: no longer a member of server {server_id}"
                )
                continue

            payload = self._build_dispatch_payload(
                conn, event, data_key=data_key, replay_scope=replay_scope
            )
            tasks.append(self._send_to_connection(conn, payload))

        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            sent_count = sum(1 for r in results if r is True)

        return sent_count

    async def broadcast_server_status(
        self,
        status_data: Dict[str, Any],
        connections: Optional[List[Connection]] = None,
    ) -> int:
        """
        Broadcast server status to all connected clients.

        Used for shutdown/restart notifications.

        Args:
            status_data: Status information containing:
                - state: "shutting_down", "restarting", "maintenance"
                - message: Human-readable message
                - estimated_downtime_seconds: Optional estimated downtime
                - restart_at: Optional restart timestamp
            connections: Optional pre-fetched connection list to avoid double-snapshot

        Returns:
            Number of connections notified
        """
        sent_count = 0
        tasks = []

        if connections is None:
            with self._lock:
                connections = self._session_manager.get_all_connections()

        # The status frame carries no per-connection field (no sequence number,
        # no event type): every client receives byte-for-byte the same payload.
        # Build and render it once for the whole broadcast instead of inside the
        # loop, where the recursive snowflake walk (and a fresh dict build) ran
        # once per recipient even though every copy was identical. The render
        # cache keeps this consistent with the other fan-out paths and lets a
        # repeated identical status broadcast reuse the same rendering.
        status_key = freeze_payload(status_data)
        payload = {
            "op": int(GatewayOpcode.SERVER_STATUS),
            # Central backstop (matches _build_dispatch_payload and
            # dispatch_raw): status_data is caller-built, so stringify
            # id-shaped keys here or a future key such as server_id
            # leaks as a JSON number that JS clients round.
            "d": self._render_cache.render(
                status_data, stringify_snowflake_ids, key=status_key
            ),
        }

        for conn in connections:
            if conn.is_authenticated:
                tasks.append(self._send_to_connection(conn, payload))

        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            sent_count = sum(1 for r in results if r is True)

        logger.info(
            f"Broadcast server status '{status_data.get('state')}' to {sent_count} connections"
        )
        return sent_count

    async def broadcast_ratchet_update(
        self,
        conversation_id: int,
        update_data: Dict[str, Any],
        connections: Optional[List[Connection]] = None,
    ) -> int:
        """
        Broadcast a RATCHET_UPDATE to all members of a conversation.

        Sent whenever the channel ratchet is rotated, split, or
        re-anchored. Connected clients can use this to invalidate
        any cached active-interval key before the next message
        arrives.

        Args:
            conversation_id: Conversation that experienced the ratchet change.
            update_data: Payload describing the change. Expected keys:
                - reason: "rotation" | "split" | "re_anchor" | ...
                - new_interval_id: Optional[int]
                - at_message_id: Optional[int]
                - at: Optional[int] ms timestamp
            connections: Optional pre-fetched connection list.

        Returns:
            Number of connections notified.
        """
        sent_count = 0
        tasks = []

        # SECURITY: the conversation's participant set is the ONE authoritative
        # audience for a ratchet update, whether or not the caller supplied a
        # pre-fetched connection list. Previously resolution ran only in the
        # ``connections is None`` branch, so a caller-supplied (possibly stale
        # or over-broad) snapshot was trusted verbatim and leaked private
        # conversation metadata -- conversation id, message anchor and timing
        # -- to connected users who are not participants. Always resolve and
        # intersect, and drop the event entirely when membership cannot be
        # determined (fail closed, like EventRouter.get_recipients).
        try:
            from src.core.messaging import get_participant_ids

            # SECURITY: only genuine integer ids from the live participant rows
            # may form the authoritative audience; coercing a malformed value
            # ("05"/5.9/True) would keep a non-member connection in the fan-out
            # and leak private ratchet metadata. Fail closed.
            participant_ids = {
                pid for pid in get_participant_ids(conversation_id) if type(pid) is int
            }
        except Exception as e:
            logger.warning(
                f"Failed to resolve participants for RATCHET_UPDATE "
                f"(conversation {conversation_id}): {e}"
            )
            return 0

        if connections is None:
            connections = self._session_manager.get_connections_for_users(
                list(participant_ids)
            )
        else:
            # Keep the caller's snapshot as an optimisation, but never let it
            # widen the audience beyond the authoritative participant set.
            connections = [
                conn
                for conn in connections
                if getattr(conn, "user_id", None) in participant_ids
            ]

        # The ``d`` payload is byte-for-byte identical for every participant:
        # the per-connection sequence number lives outside ``d``, on the frame.
        # Build and render it once for the whole fan-out, then share the rendered
        # object -- the same pattern ``dispatch_event`` uses for DISPATCH
        # fan-outs. Building the dict and running the recursive snowflake walk
        # inside the loop paid O(payload) work once per recipient even though
        # every copy was identical. The render cache is this dispatcher's
        # bounded, in-process LRU (no cross-node mutable state), and audience
        # resolution, the fail-closed participant check and replay recording
        # below are unchanged.
        ratchet_data = {
            "conversation_id": int(conversation_id),
            **dict(update_data),
        }
        data_key = freeze_payload(ratchet_data)
        # One gate-bundle resolution for the whole broadcast (see
        # ``dispatch_event``) instead of one authority resolution per socket.
        ratchet_scope = (None, conversation_id)
        authz_bundle = _resolve_live_authz_bundle(ratchet_scope)

        for conn in connections:
            if not conn.is_authenticated:
                continue
            # LIVE choke-point re-check. The participant set resolved above
            # is the audience at resolution time, but a participant can be
            # removed before this send (and a caller may hand in a snapshot
            # resolved even earlier). Every other private LIVE fan-out
            # re-checks current access here in ``_live_dispatch_authorized``;
            # this path did not, so a removed participant kept receiving
            # private ratchet metadata on an open socket. RESUME replay of
            # this frame already re-checks the same (None, conversation_id)
            # scope. A verified removal withholds the frame; an unavailable
            # authority keeps the established LIVE fallback. A ratchet frame
            # has no actor, so only the membership arms apply.
            if not self._live_dispatch_authorized(
                getattr(conn, "user_id", None),
                ratchet_scope,
                authz_bundle=authz_bundle,
            ):
                logger.debug(
                    f"Dropping live RATCHET_UPDATE for connection "
                    f"{conn.connection_id}: no longer a participant in "
                    f"conversation {conversation_id}"
                )
                continue
            # F9: ratchet rotations must be sequenced and recorded in the
            # session replay buffer exactly like every other dispatched
            # event. Previously the frame was built once without an ``s``
            # and sent raw, so clients could not dedupe it across
            # reconnects and a rotation that fired while a participant was
            # disconnected was never redelivered on resume -- leaving that
            # client with a stale ratchet interval key.
            payload = {
                "op": int(GatewayOpcode.RATCHET_UPDATE),
                "t": "RATCHET_UPDATE",
                "s": conn.increment_sequence(),
                "d": self._render_cache.render(
                    ratchet_data, stringify_snowflake_ids, key=data_key
                ),
            }
            if conn.session_id:
                self._session_manager.record_event(
                    conn.session_id,
                    payload,
                    authz_scope=(None, conversation_id),
                )
            tasks.append(self._send_to_connection(conn, payload))

        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            sent_count = sum(1 for r in results if r is True)

        logger.info(
            f"Broadcast RATCHET_UPDATE for conversation {conversation_id} "
            f"to {sent_count} connections (reason={update_data.get('reason')})"
        )
        return sent_count

    async def close_user_connections(
        self,
        user_id: int,
        close_code: int = GatewayCloseCode.AUTHENTICATION_FAILED,
        reason: str = "Session revoked",
    ) -> int:
        """Close every local gateway connection belonging to ``user_id``.

        Session revocation must invalidate the live socket *server-side*, not
        merely push a client-side hint: a ``SECURITY_LOGOUT``/``SECURITY_ALERT``
        frame tells a well-behaved client to disconnect, but the socket itself
        stays authenticated and usable until it is actually closed. The global
        logout route already calls :meth:`close_all_connections`; per-user
        revocation needs the same guarantee scoped to one user.

        Uses a non-resumable close code by default so a revoked session cannot
        immediately resume the gateway session over a fresh socket. Mirrors
        :meth:`close_all_connections`'s drain-before-close handshake and is
        non-raising: one bad socket cannot block revocation of the others.
        Returns the number of connections closed.

        Owner matching is canonical, mirroring
        :meth:`close_session_connections`: the target and each stored
        ``user_id`` are compared via ``_canonical_decimal_id``, so a socket
        bound under the string twin (``"9401"``) is still closed by the
        int-typed revoke, while a bool/float target or stored identity --
        which ``int()`` would silently coerce onto user 1 or a truncated
        id -- never matches. The previous ``int(user_id)`` plus the
        ``_user_connections`` dict lookup missed the string twin entirely
        and coerced ``True``/``9401.9`` onto real owners. Managers
        without ``get_all_connections`` are queried under both the int
        and string-twin keys (de-duplicated) so the fallback cannot
        reintroduce that survivor.
        """
        uid = _canonical_decimal_id(user_id)
        if uid is None:
            return 0
        with self._lock:
            get_all = getattr(self._session_manager, "get_all_connections", None)
            if callable(get_all):
                connections = [
                    conn
                    for conn in cast(Iterable[Any], get_all())
                    if _canonical_decimal_id(getattr(conn, "user_id", None)) == uid
                ]
            else:
                # Legacy managers without ``get_all_connections`` look the
                # owner up by exact dict key (the real ``_user_connections``
                # shape), so an int-only query misses a socket bound under
                # the string twin. Query both forms, de-duplicate matches
                # (an int-coercing manager returns the same socket twice),
                # and keep the canonical filter on every candidate.
                connections = []
                seen_conn_ids = set()
                session_manager = cast(Any, self._session_manager)
                for key in (uid, str(uid)):
                    for conn in session_manager.get_user_connections(key):
                        if id(conn) in seen_conn_ids:
                            continue
                        if _canonical_decimal_id(getattr(conn, "user_id", None)) == uid:
                            seen_conn_ids.add(id(conn))
                            connections.append(conn)

        if not connections:
            return 0

        async def _close_conn(conn) -> bool:
            try:
                flush = getattr(conn, "flush_outbound", None)
                if flush is not None:
                    await flush()
                conn.set_disconnecting()
                await conn.websocket.close(code=close_code, reason=reason)
                conn.set_disconnected()
                return True
            except Exception as e:
                logger.debug(f"Error closing connection {conn.connection_id}: {e}")
                return False

        results = await asyncio.gather(
            *(_close_conn(conn) for conn in connections), return_exceptions=True
        )
        closed_count = sum(1 for result in results if result is True)
        logger.info(
            f"Closed {closed_count} gateway connections for user {uid} "
            f"on session revocation"
        )
        return closed_count

    async def close_session_connections(
        self,
        user_id: int,
        auth_session_id: int,
        close_code: int = GatewayCloseCode.AUTHENTICATION_FAILED,
        reason: str = "Session revoked",
    ) -> int:
        """Close only local sockets bound to one *auth* session.

        Unlike :meth:`close_user_connections` (which blanket-closes every socket
        of a user), this targets the single session being revoked. A connection
        records ``auth_session_id`` from the verified ``TokenInfo.session_id``
        at IDENTIFY/RESUME; ``session_id`` on the connection is the unrelated
        gateway replay id. Matching is strict (both ids must agree and neither
        may be ``None``) so revoking session X can never close a still-valid
        session Y's socket, and unbound/bot sockets are never matched. Both
        sides are compared in canonical decimal form: a socket whose binding
        arrived in string form (the string twin the shared-snapshot decoder
        and the RESUME binding matcher accept) must still be closed by the
        int-typed revoke, while a bool/float identity -- which ``int()``
        would silently coerce onto a real owner (1, or a truncated id) --
        never matches.

        Uses a non-resumable close code by default and is non-raising, matching
        :meth:`close_user_connections`. Managers without
        ``get_all_connections`` are queried under both the int and
        string-twin owner keys (de-duplicated), mirroring
        :meth:`close_user_connections`, so the fallback cannot leave a
        twin-bound socket alive. Returns the number closed.
        """
        uid = _canonical_decimal_id(user_id)
        sid = _canonical_decimal_id(auth_session_id)
        if uid is None or sid is None:
            return 0
        with self._lock:
            get_all = getattr(self._session_manager, "get_all_connections", None)
            if callable(get_all):
                connections = list(cast(Iterable[Any], get_all()))
            else:
                # Legacy managers without ``get_all_connections`` look the
                # owner up by exact dict key (the real ``_user_connections``
                # shape), so a single-form query misses a socket bound
                # under the other twin. Query both forms and de-duplicate
                # (an int-coercing manager returns the same socket twice);
                # the canonical filter below still rejects bool/float
                # stored identities on both the user and session ids.
                # Without this fallback the unconditional
                # ``get_all_connections()`` call raised and the revoked
                # session's socket survived (callers swallow the error).
                connections = []
                seen_conn_ids = set()
                session_manager = cast(Any, self._session_manager)
                for key in (uid, str(uid)):
                    for conn in session_manager.get_user_connections(key):
                        if id(conn) in seen_conn_ids:
                            continue
                        if _canonical_decimal_id(getattr(conn, "user_id", None)) == uid:
                            seen_conn_ids.add(id(conn))
                            connections.append(conn)
        targets = [
            conn
            for conn in connections
            if _canonical_decimal_id(getattr(conn, "auth_session_id", None)) == sid
            and _canonical_decimal_id(getattr(conn, "user_id", None)) == uid
        ]
        if not targets:
            return 0

        async def _close_conn(conn) -> bool:
            try:
                flush = getattr(conn, "flush_outbound", None)
                if flush is not None:
                    await flush()
                conn.set_disconnecting()
                await conn.websocket.close(code=close_code, reason=reason)
                conn.set_disconnected()
                return True
            except Exception as e:
                logger.debug(
                    f"Error closing session connection {conn.connection_id}: {e}"
                )
                return False

        results = await asyncio.gather(
            *(_close_conn(conn) for conn in targets), return_exceptions=True
        )
        closed_count = sum(1 for result in results if result is True)
        logger.info(
            f"Closed {closed_count} gateway connections for revoked session {sid} "
            f"(user {uid})"
        )
        return closed_count

    async def close_all_connections(
        self,
        close_code: int = 4017,
        reason: str = "Server shutting down",
        notify_first: bool = True,
        grace_period_seconds: float = 2.0,
    ) -> int:
        """
        Gracefully close all WebSocket connections.

        Args:
            close_code: WebSocket close code (default: SERVER_SHUTDOWN)
            reason: Close reason message
            notify_first: Whether to send SERVER_STATUS before closing
            grace_period_seconds: Time to wait after notification before closing

        Returns:
            Number of connections closed
        """
        with self._lock:
            connections = self._session_manager.get_all_connections()

        if not connections:
            return 0

        # Notify clients first if requested (reuse the same connection snapshot)
        if notify_first:
            await self.broadcast_server_status(
                {
                    "state": "shutting_down",
                    "message": reason,
                    "closing_in_seconds": grace_period_seconds,
                },
                connections=connections,
            )
            # Give clients time to receive the notification
            await asyncio.sleep(grace_period_seconds)

        closed_count = 0
        tasks = []

        async def _close_conn(conn):
            try:
                # Drain any coalesced frames before the close handshake.
                flush = getattr(conn, "flush_outbound", None)
                if flush is not None:
                    await flush()
                conn.set_disconnecting()
                await conn.websocket.close(code=close_code, reason=reason)
                conn.set_disconnected()
                return True
            except Exception as e:
                logger.debug(f"Error closing connection {conn.connection_id}: {e}")
                return False

        for conn in connections:
            tasks.append(_close_conn(conn))

        if tasks:
            results = await asyncio.gather(*tasks, return_exceptions=True)
            closed_count = sum(1 for r in results if r is True)

        logger.info(f"Closed {closed_count} WebSocket connections")
        return closed_count
