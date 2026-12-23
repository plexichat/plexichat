"""
Reaction routes - Message reaction endpoints.
"""

from src.core.bounded_tasks import BoundedTaskRegistry
from src.core.reactions.manager.bounds import validate_route_emoji
from src.core.security.hardening import SNOWFLAKE_MAX, bounded_int, parse_id

from typing import List, Optional
from fastapi import APIRouter, HTTPException, Depends, Query, Request

import src.api as api
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.routes.users.helpers import (
    authenticated_cache_key,
    require_user_token,
)
from src.api.schemas.reactions import ReactionResponse, ReactionUserResponse
from src.api.schemas.common import SnowflakeID, ErrorResponse, SuccessResponse
from src.core import ratelimit
from src.core.database import cached, invalidate_pattern
from src.core.database.cache.request_local import coalesced_cache_get
from src.core.reactions.exceptions import InvalidEmojiError, MessageNotFoundError
import utils.logger as logger

# Bulk reaction removals are privileged/moderator-style state changes. Record
# them in the shared audit sink with the token-authenticated actor so the actor
# and target remain recoverable instead of living only in a transient log.
from src.api.routes.admin._audit import log_admin_mutation

router = APIRouter(tags=["Reactions"])

# Detached reaction fan-out is best-effort: the mutation is already committed
# when the event is dispatched, and clients refetch or receive the next event.
# One registry per family keeps a reaction burst from shedding (or being shed
# by) typing acks or message broadcasts, and caps memory when the dispatcher
# falls behind the (very hot) add/remove/wipe paths.
_reaction_tasks = BoundedTaskRegistry("Reaction event")


# --- per-request coalescing of the message -> conversation identity ----------
#
# Every reaction mutation runs the live view gate (``_require_channel_view``),
# which resolves the message's conversation id, and then re-resolves the *same*
# message identity in the post-write event fan-out (``_dispatch_reaction_event``)
# to find the recipient audience. Outside a memo that is two identical lookups
# per request. Both sites now go through a request-local store keyed by the full
# (user, message) identity, so the second lookup is served from a per-request
# dict. The store lives only for this ASGI request (see ``request_local``): the
# live permission gate still runs on every request, so a revocation between
# requests is never served from a stale verdict. ``None`` is memoised too (a
# missing conversation stays missing for this request); an authoritative
# exception is never memoised and still propagates to the gate's fail-closed
# path.
def _reaction_conversation_cache_key(user_id, message_id) -> str:
    """Request-local memo key for a reaction conversation-id resolution."""
    return f"reaction:conv:{int(user_id)}:{int(message_id)}"


def _resolve_reaction_conversation_id(reactions, user_id, message_id):
    """Resolve a message's conversation id at most once per request.

    The caller's live view gate and the post-write event payload both need the
    same ``get_conversation_id_from_message(message_id)`` verdict. The memo
    holds exactly what that authoritative resolver returned, including
    ``None``; exceptions propagate uncached. No identity or verdict crosses a
    request or viewer boundary because the backing store is request-local.
    """
    return coalesced_cache_get(
        _reaction_conversation_cache_key(user_id, message_id),
        loader=lambda: reactions.get_conversation_id_from_message(message_id),
    )


# GET /channels/{id}/messages/{id}/reactions is the hottest read in this
# module: every message view hydrates the reaction rows, aggregates counts and
# the per-viewer ``me`` flag, then serializes the list. Memoize the serialized
# body for a short window. The key is partitioned per credential by
# ``authenticated_cache_key`` (bot tokens get their own namespace, so a bot and
# its owner never share an entry), and the caller re-checks message access on
# every request *before* the cache lookup, so a revoked membership can never be
# served a still-warm body. Every reaction mutation drops the whole namespace
# because counts are visible to all viewers of the message. The L1 copy is
# deliberately short-lived to bound cross-worker staleness after invalidation.
# Concurrent cold misses are coalesced (single-flight) so a burst of message
# views cannot stampede the reaction loader, and a just-expired local copy is
# served for at most ``_REACTION_READ_STALE_TTL`` more seconds while one refresh
# runs in the background (bounded stale-while-revalidate). Invalidation clears
# both the stale copy and any in-flight refresh.
#
# The single-flight above is process-local, so on a cold miss every replica
# that shares this credential-scoped key still independently re-runs the same
# reaction hydration and serialization -- a short TTL expiry stampedes the
# backing store fleet-wide. Take a short, token-guarded claim on the shared
# backend (the same cross-worker helper the message-page and presence-target
# caches use): the fleet computes the body once per burst, bounded waiters
# reuse the published value, and a worker that cannot take the claim still
# computes directly (fail closed -- at least one result is produced).
_REACTION_READ_CACHE_TTL = 10
_REACTION_READ_L1_TTL = 2
_REACTION_READ_STALE_TTL = 3
_REACTION_READ_PREFIX = "reaction_read_api"


def _invalidate_reaction_read_cache() -> bool:
    """Drop cached reaction bodies only after the shared copies are deleted.

    The single-message reaction body lives in the ``reaction_read_api``
    namespace, but reaction pills (emoji, count and the per-viewer ``me`` flag)
    are ALSO hydrated into the cached channel-message-list body. That page is
    memoized in the shared ``messages_api`` body cache and in the in-process
    render LRU. Invalidating only the reaction namespace left a window where a
    page cached before an add/remove kept serving a pill for a reaction that no
    longer existed -- and a ``me`` flag for the wrong state.

    The authoritative shared deletes run FIRST (each ``invalidate_pattern``
    bumps the generation / clears in-flight refreshes before its broker delete).
    A cached read rehydrates a local render miss from the still-live shared
    ``messages_api`` body, so clearing the in-process render LRU unconditionally
    -- even when a broker delete failed -- let the very next message-list read
    resurrect a stale reaction pill the caller had invalidated. Local eviction
    is now conditional on both shared deletes succeeding (fail closed); with no
    shared tier to reconcile it stays unconditional. Returns ``True`` only when
    the local tier was evicted.
    """
    from src.core.database import valkey_available

    had_broker = valkey_available()
    try:
        removed_reactions = invalidate_pattern(f"{_REACTION_READ_PREFIX}:*")
        removed_pages = invalidate_pattern("*messages_api:*")
    except Exception as e:
        logger.debug(f"reaction mutation shared invalidation failed: {e}")
        # Shared copies are still live: keep the local render L1 so no read can
        # rehydrate a stale pill from the broker (fail closed).
        return False
    if had_broker and (removed_reactions == 0 or removed_pages == 0):
        # At least one authoritative delete did not complete. Retain local
        # ownership so a retry can reconcile both tiers (fail closed).
        logger.debug(
            "Kept local reaction render cache: shared invalidation did not complete"
        )
        return False
    try:
        from src.api.routes.messages.render_cache import get_render_cache

        get_render_cache().clear()
    except Exception as e:
        # Invalidation is best-effort only for the in-process tier; the shared
        # body cache above is authoritative. Never let a render-cache failure
        # turn a successful reaction mutation into a 500.
        logger.debug(f"reaction mutation render-cache clear failed: {e}")
    return True


@cached(
    ttl=_REACTION_READ_CACHE_TTL,
    prefix=_REACTION_READ_PREFIX,
    key_builder=authenticated_cache_key(_REACTION_READ_PREFIX),
    l1_ttl=_REACTION_READ_L1_TTL,
    single_flight=True,
    stale_while_revalidate=True,
    stale_ttl=_REACTION_READ_STALE_TTL,
    cross_worker_flight=True,
)
async def _load_reactions(*, message_id: int, current_user: TokenInfo) -> list[dict]:
    """Cold path for GET .../reactions: hydrate and serialize the pills.

    Returns JSON-safe dicts so a cache hit (which reconstructs dicts) and a
    miss are byte-for-byte identical after the caller re-validates the models.
    The credential is part of the key because both the ``me`` flag and the
    blocked-user filter depend on the authenticated viewer.
    """
    reactions = api.get_reactions()
    if reactions is None:
        return []
    result = reactions.get_reactions(current_user.user_id, message_id)
    return [
        ReactionResponse(
            emoji=r.emoji,
            count=r.count,
            me=r.me,
            url=getattr(r, "url", None),
            is_custom=getattr(r, "is_custom", False),
            custom_emoji_id=getattr(r, "custom_emoji_id", None),
        ).model_dump(mode="json")
        for r in result.reactions
    ]


def _validated_emoji(emoji: str) -> str:
    """Decode, validate and normalize an emoji path segment.

    All emoji routes (add, remove, moderator wipe, reactor lookup) call this
    helper, so the same boundary check now applies to every one of them.
    """
    try:
        return validate_route_emoji(emoji)
    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid emoji"}},
        ) from exc


def _validate_message_in_channel(reactions, mid: int, cid: int) -> int:
    """Verify the message actually lives in the URL's channel.

    Prevents writing a reaction via one channel while broadcasting an event
    that claims another (attacker-controlled) channel id. Returns the real
    channel id used for events.
    """
    try:
        context = reactions.resolve_message_channel(mid)
    except Exception:
        context = None

    if not context:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Message not found"}},
        )

    real_channel_id = context.get("channel_id")
    if real_channel_id is None or str(real_channel_id) != str(cid):
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Message not found"}},
        )
    return int(real_channel_id)


def _require_channel_view(reactions, user_id: int, mid: int, action: str):
    """Fail closed when the actor cannot VIEW the message's channel.

    The core manager gates reaction writes on participation (server membership)
    plus ``messages.add_reactions`` / ``messages.manage``, but treats view
    access (``messages.read``) as a separate bit. Without this gate a member
    denied view by a channel override -- or a moderator who cannot see the
    channel -- can still write reactions there. Resolve the channel
    membership-agnostically so a revoked viewer is denied even though they
    remain a server member. DMs have no server channel row and are left to the
    manager's own participant gate.

    Returns the proved backing-channel verdict as a scalar dict
    (``server_id`` / ``channel_id``) ONLY when this gate conclusively proved
    ``messages.read`` on a backing server channel in this request. Callers
    (the add route's timeout check) reuse that server scope instead of
    re-probing ``get_channel`` for the same channel, mirroring the message
    edit route. DM/group, unwired-stub and unextractable verdicts return
    ``None`` and callers keep their existing probes exactly as before. Every
    denial raises exactly as before.
    """
    servers_mod = api.get_servers()
    if not servers_mod:
        # The reverse lookup cannot be evaluated without the servers module.
        # A private-channel conversation_id alias can exist in the DB
        # independently of that module, so deferring to the manager here would
        # let a member denied messages.read react in a private channel. Deny
        # instead; a wired store with no backing channel still allows genuine
        # DMs below.
        raise HTTPException(
            status_code=403,
            detail={
                "error": {
                    "code": 403,
                    "message": f"Cannot {action} this message",
                }
            },
        )
    if not hasattr(servers_mod, "get_channel_by_conversation"):
        # A wired manager stub without the reverse-lookup API has no channel
        # view bit to check; defer to the manager's own fail-closed checks as
        # for DMs. This is the pre-existing wired control, unchanged.
        return

    conv_id = _resolve_reaction_conversation_id(reactions, user_id, mid)
    try:
        srv_channel = (
            servers_mod.get_channel_by_conversation(conv_id) if conv_id else None
        )
    except Exception as exc:
        # The servers module IS wired but the reverse lookup raised. We cannot
        # verify ``messages.read``, so fail closed instead of allowing the
        # write. Only a genuinely absent API above defers to the manager.
        raise HTTPException(
            status_code=403,
            detail={
                "error": {
                    "code": 403,
                    "message": f"Cannot {action} this message",
                }
            },
        ) from exc

    if srv_channel and not servers_mod.has_permission(
        user_id,
        srv_channel["server_id"],
        "messages.read",
        srv_channel["id"],
    ):
        raise HTTPException(
            status_code=403,
            detail={
                "error": {
                    "code": 403,
                    "message": f"Cannot {action} this message",
                }
            },
        )

    if srv_channel:
        # Scalars only: the add route's timeout check needs the proved
        # server scope, not the channel row. Extraction is defensive: any
        # shape that does not cleanly yield both ids returns None so the
        # caller keeps its fail-closed probe.
        try:
            if isinstance(srv_channel, dict):
                verdict_server_id = srv_channel.get("server_id")
                verdict_channel_id = srv_channel.get("id")
            else:
                verdict_server_id = getattr(srv_channel, "server_id", None)
                verdict_channel_id = getattr(srv_channel, "id", None)
            if verdict_server_id and verdict_channel_id:
                return {
                    "server_id": verdict_server_id,
                    "channel_id": verdict_channel_id,
                }
        except Exception:
            return None
    return None


async def _dispatch_reaction_event(
    event_type: str,
    user_id: int,
    message_id: int,
    channel_id: int,
    emoji: str,
) -> None:
    """Helper to dispatch reaction events via WebSocket.

    The acting user is excluded from the fan-out: REST callers already apply
    optimistic updates locally and must not receive an echo (double-count).
    Recipients come from the shared, fail-closed
    ``resolve_channel_event_recipients`` resolver so a restricted-channel
    reaction never reaches a member who cannot view the channel.
    """
    try:
        from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
        from src.core.events.models import Event
        from src.core.events.types import EventType

        if not ws_is_setup():
            return

        dispatcher = get_dispatcher()
        reactions = api.get_reactions()

        if not reactions:
            return

        # Get the conversation ID from the message (shared with the live
        # gate through the request-local memo -- one lookup per request).
        conversation_id = _resolve_reaction_conversation_id(
            reactions, user_id, message_id
        )
        if not conversation_id:
            return

        # The raw ``msg_participants.user_id`` projection is NOT an audience:
        # server channels seed participation for every member, so a member
        # denied ``channels.view`` (or a private-thread non-member) still
        # received MESSAGE_REACTION_ADD/REMOVE for a restricted channel. Use
        # the shared resolver, which filters by channels.view / exact thread
        # membership, excludes the actor, applies the two-way block gate and
        # fails closed (empty list) when the audience cannot be verified.
        from src.core.events.gateway_emit import resolve_channel_event_recipients

        recipient_ids = resolve_channel_event_recipients(channel_id, actor_id=user_id)
        if not recipient_ids:
            return

        evt_type = {
            "add": EventType.MESSAGE_REACTION_ADD,
            "remove": EventType.MESSAGE_REACTION_REMOVE,
            "remove_emoji": EventType.MESSAGE_REACTION_REMOVE_EMOJI,
        }[event_type]

        event = Event(
            event_type=evt_type,
            data={
                "user_id": str(user_id),
                "message_id": str(message_id),
                "channel_id": str(channel_id),
                "emoji": emoji,
            },
        )
        await dispatcher.dispatch_event(event, recipient_ids)

    except Exception as e:
        logger.debug(f"Failed to dispatch reaction event for message {message_id}: {e}")


@router.put(
    "/channels/{channel_id}/messages/{message_id}/reactions/{emoji:path}",
    response_model=SuccessResponse,
    summary="Add reaction",
    responses={
        400: {
            "model": ErrorResponse,
            "description": "Invalid message ID or channel ID or emoji",
        },
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Message not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Reactions module not available"},
    },
)
async def add_reaction(
    channel_id: str,
    message_id: str,
    emoji: str,
    request: Request,
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    """
    Add a reaction to a message.

    Adds the specified emoji reaction to the message.
    """
    # A bot token's ``user_id`` is its human owner. Reject bot credentials
    # BEFORE the rate-limit spend below charges the owner's
    # ``user:<owner>:route:PUT /reactions`` bucket (and lets a leaked bot
    # evade its own quota), and before any view/permission gate can reject.
    require_user_token(current_user)
    # Rate limit reactions: 10 per second per user
    rl_result = await ratelimit.acheck_rate_limit(
        user_id=current_user.user_id,
        route="PUT /reactions",
        is_internal=getattr(request.state, "is_internal", False),
    )
    if not rl_result.allowed:
        raise HTTPException(
            status_code=429,
            detail={
                "error": {
                    "code": 429,
                    "message": f"Rate limited. Try again in {rl_result.retry_after}s",
                }
            },
            headers={"Retry-After": str(rl_result.retry_after)},
        )

    reactions = api.get_reactions()
    if not reactions:
        logger.error("Reactions module not available")
        raise HTTPException(
            status_code=503,
            detail={
                "error": {"code": 503, "message": "Reactions module not available"}
            },
        )

    try:
        try:
            mid = parse_id(message_id, "message_id")
        except (ValueError, TypeError):
            logger.warning(f"Invalid message ID format for reaction: {message_id}")
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid message ID"}},
            )

        try:
            cid = parse_id(channel_id, "channel_id")
        except (ValueError, TypeError):
            logger.warning(f"Invalid channel ID format for reaction: {channel_id}")
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid channel ID"}},
            )

        # Validate the message actually belongs to this channel BEFORE any
        # write or event emission (never trust the URL channel id).
        real_cid = _validate_message_in_channel(reactions, mid, cid)

        # Fail closed: writing a reaction requires the ability to VIEW the
        # channel. The core manager gates ``messages.add_reactions`` but treats
        # view access (``messages.read``) as a separate bit, so a server member
        # denied view by a channel override could otherwise react to a message
        # in a channel they cannot see (the reaction fan-out already hides such
        # members from events). Use the canonical helper so an unwired or
        # broken servers module denies rather than skipping the gate; the
        # removal/clear paths already route through it. DMs have no server
        # channel row and are left to the manager's own participant gate.
        _gate_verdict = _require_channel_view(
            reactions, current_user.user_id, mid, "react to"
        )
        if not isinstance(_gate_verdict, dict):
            _gate_verdict = None

        # Check for server timeout. When the gate conclusively proved
        # messages.read on the backing channel matching the validated real
        # channel, its server_id scalar is reused and the duplicate
        # get_channel(real_cid) probe is skipped, mirroring the edit route.
        # DM/group, unproven and backing-mismatch verdicts keep the probe
        # below exactly as before, so the timeout derivation is unchanged.
        servers_mod = api.get_servers()
        if servers_mod:
            try:
                server_id = None
                _verdict_matched = False
                if _gate_verdict is not None:
                    try:
                        if int(_gate_verdict.get("channel_id") or 0) == int(
                            real_cid
                        ) and _gate_verdict.get("server_id"):
                            server_id = _gate_verdict["server_id"]
                            _verdict_matched = True
                    except (TypeError, ValueError):
                        server_id = None
                        _verdict_matched = False
                if not _verdict_matched:
                    channel = servers_mod.get_channel(real_cid, current_user.user_id)
                    if channel:
                        server_id = getattr(channel, "server_id", None)
                if server_id:
                    if hasattr(servers_mod, "is_timed_out"):
                        if servers_mod.is_timed_out(current_user.user_id, server_id):
                            raise HTTPException(
                                status_code=403,
                                detail={
                                    "error": {
                                        "code": 403,
                                        "message": "You are currently timed out in this server",
                                    }
                                },
                            )
            except Exception as e:
                if (
                    isinstance(e, HTTPException)
                    and getattr(e, "status_code", None) == 403
                ):
                    raise

        try:
            decoded_emoji = _validated_emoji(emoji)

            reactions.add_reaction(current_user.user_id, mid, decoded_emoji)
            _invalidate_reaction_read_cache()

            # Fire-and-forget WebSocket event dispatch (real channel id)
            _reaction_tasks.spawn(
                _dispatch_reaction_event(
                    "add", current_user.user_id, mid, real_cid, decoded_emoji
                )
            )

            return SuccessResponse(success=True, message=None)
        except HTTPException:
            # ``_validated_emoji`` already produced the documented 400 (for
            # example an invisible control character or a blank token). The
            # broad handler below used to swallow it and answer 500, turning a
            # client error into a server fault.
            raise
        except Exception as e:
            exc_name = type(e).__name__
            if "NotFound" in exc_name:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Message not found"}},
                )
            elif "Exists" in exc_name:
                return SuccessResponse(success=True, message=None)
            elif "Permission" in exc_name:
                logger.warning(
                    f"User {current_user.user_id} denied permission to react to message {mid}"
                )
                raise HTTPException(
                    status_code=403,
                    detail={"error": {"code": 403, "message": "Access denied"}},
                )
            elif "Invalid" in exc_name or "Limit" in exc_name:
                raise HTTPException(
                    status_code=400,
                    detail={"error": {"code": 400, "message": "Invalid request"}},
                )
            elif "Blocked" in exc_name:
                raise HTTPException(
                    status_code=403,
                    detail={
                        "error": {
                            "code": 403,
                            "message": "Cannot react to this message",
                        }
                    },
                )

            logger.error(
                f"Failed to add reaction to message {mid} for user {current_user.user_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {
                        "code": 500,
                        "message": "Failed to add reaction",
                    }
                },
            )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Unexpected error in add_reaction for message {message_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.delete(
    "/channels/{channel_id}/messages/{message_id}/reactions/{emoji:path}/all",
    response_model=SuccessResponse,
    summary="Remove all reactions of one emoji (moderator)",
    responses={
        400: {
            "model": ErrorResponse,
            "description": "Invalid message ID or channel ID or emoji",
        },
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {
            "model": ErrorResponse,
            "description": "Not authorized to remove reactions",
        },
        404: {"model": ErrorResponse, "description": "Message not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Reactions module not available"},
    },
)
async def clear_reactions_for_emoji(
    channel_id: str,
    message_id: str,
    emoji: str,
    request: Request,
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    """
    Moderator action: remove every reaction of a specific emoji from a message.

    Requires manage-messages permission. Emits MESSAGE_REACTION_REMOVE_EMOJI
    to connected clients so reaction pills update live without a refresh.

    NOTE: this route MUST be declared BEFORE the single-user
    ``DELETE .../reactions/{emoji:path}`` route. Starlette matches routes in
    registration order and the ``path`` convertor is greedy, so a later
    declaration would swallow ``.../reactions/<emoji>/all`` as emoji
    "<emoji>/all" and the moderator wipe would be unreachable.
    """
    # A bot token's ``user_id`` is its human owner: reject it before the
    # owner-scoped rate-limit bucket is charged below.
    require_user_token(current_user)
    rl_result = await ratelimit.acheck_rate_limit(
        user_id=current_user.user_id,
        route="DELETE /reactions/emoji/all",
        is_internal=getattr(request.state, "is_internal", False),
    )
    if not rl_result.allowed:
        raise HTTPException(
            status_code=429,
            detail={
                "error": {
                    "code": 429,
                    "message": f"Rate limited. Try again in {rl_result.retry_after}s",
                }
            },
            headers={"Retry-After": str(rl_result.retry_after)},
        )

    reactions = api.get_reactions()
    if not reactions:
        raise HTTPException(
            status_code=503,
            detail={
                "error": {"code": 503, "message": "Reactions module not available"}
            },
        )

    try:
        mid = parse_id(message_id, "message_id")
        cid = parse_id(channel_id, "channel_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid message or channel ID"}},
        )

    # Validate the message actually belongs to this channel BEFORE any write
    # or event emission.
    real_cid = _validate_message_in_channel(reactions, mid, cid)

    # Fail closed: clearing reactions requires view access to the channel.
    _require_channel_view(reactions, current_user.user_id, mid, "remove reactions from")

    try:
        decoded_emoji = _validated_emoji(emoji)

        removed = reactions.remove_all_reactions_for_emoji(
            current_user.user_id, mid, decoded_emoji
        )
    except Exception as e:
        exc_name = type(e).__name__
        if "NotFound" in exc_name:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Message not found"}},
            )
        if "Forbidden" in exc_name or "Permission" in exc_name:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": 403,
                        "message": "Not authorized to remove these reactions",
                    }
                },
            )
        if "Invalid" in exc_name or "Limit" in exc_name:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid request"}},
            )
        logger.error(
            f"Failed to remove emoji reactions for message {mid}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={
                "error": {"code": 500, "message": "Failed to remove emoji reactions"}
            },
        )

    # Audit the successful moderator wipe. The actor is the identity the
    # server authenticated for this request, never a caller-supplied value;
    # the target is the message whose reactions were removed.
    log_admin_mutation(
        request,
        int(current_user.user_id),
        "reactions.remove_all_for_emoji",
        "message",
        target_id=mid,
        details={
            "channel_id": real_cid,
            "emoji": decoded_emoji,
            "removed": removed,
        },
    )

    _invalidate_reaction_read_cache()

    # Fire-and-forget WebSocket event dispatch so clients drop stale pills.
    _reaction_tasks.spawn(
        _dispatch_reaction_event(
            "remove_emoji", current_user.user_id, mid, real_cid, decoded_emoji
        )
    )

    return SuccessResponse(success=True, message=f"Removed {removed} reactions")


@router.delete(
    "/channels/{channel_id}/messages/{message_id}/reactions/{emoji:path}",
    response_model=SuccessResponse,
    summary="Remove reaction",
    responses={
        400: {
            "model": ErrorResponse,
            "description": "Invalid message ID or channel ID or emoji",
        },
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Message not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Reactions module not available"},
    },
)
async def remove_reaction(
    channel_id: str,
    message_id: str,
    emoji: str,
    request: Request,
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    """
    Remove own reaction from a message.

    Removes the specified emoji reaction from the message.
    """
    # A bot token's ``user_id`` is its human owner: reject it before the
    # owner-scoped rate-limit bucket is charged below.
    require_user_token(current_user)
    # Rate limit reaction removal: 15 per second per user
    rl_result = await ratelimit.acheck_rate_limit(
        user_id=current_user.user_id,
        route="DELETE /reactions",
        is_internal=getattr(request.state, "is_internal", False),
    )
    if not rl_result.allowed:
        raise HTTPException(
            status_code=429,
            detail={
                "error": {
                    "code": 429,
                    "message": f"Rate limited. Try again in {rl_result.retry_after}s",
                }
            },
            headers={"Retry-After": str(rl_result.retry_after)},
        )

    reactions = api.get_reactions()
    if not reactions:
        logger.error("Reactions module not available")
        raise HTTPException(
            status_code=503,
            detail={
                "error": {"code": 503, "message": "Reactions module not available"}
            },
        )

    try:
        try:
            mid = parse_id(message_id, "message_id")
        except (ValueError, TypeError):
            logger.warning(
                f"Invalid message ID format for reaction removal: {message_id}"
            )
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid message ID"}},
            )

        try:
            cid = parse_id(channel_id, "channel_id")
        except (ValueError, TypeError):
            logger.warning(
                f"Invalid channel ID format for reaction removal: {channel_id}"
            )
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid channel ID"}},
            )

        # Fail closed: removing a reaction requires view access to the channel.
        # Kept outside the inner try so its 403 is not rewritten to a 500.
        _require_channel_view(
            reactions, current_user.user_id, mid, "remove reactions from"
        )

        try:
            # Validate the message actually belongs to this channel BEFORE any
            # write or event emission.
            real_cid = _validate_message_in_channel(reactions, mid, cid)

            # URL decode the emoji if needed

            decoded_emoji = _validated_emoji(emoji)

            reactions.remove_reaction(current_user.user_id, mid, decoded_emoji)
            _invalidate_reaction_read_cache()

            # Fire-and-forget WebSocket event dispatch (real channel id)
            _reaction_tasks.spawn(
                _dispatch_reaction_event(
                    "remove", current_user.user_id, mid, real_cid, decoded_emoji
                )
            )

            return SuccessResponse(success=True, message=None)
        except InvalidEmojiError:
            # M5: invalid emoji on remove is a client error (400), not a
            # server error. Explicit class handler (mirrors the PUT
            # add_reaction Invalid -> 400 mapping); genuine server errors
            # still fall through to the generic 500 below.
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid emoji"}},
            )
        except HTTPException:
            # ``_validate_message_in_channel`` already raised the right
            # 404 for a message that does not belong to this channel. The
            # broad handler below used to swallow it and rewrite the
            # refusal as a 500, which both mislabelled it and let the
            # status line distinguish existing from missing message ids.
            raise
        except MessageNotFoundError:
            # The message is gone (deleted) or invisible to this caller. Answer
            # exactly like a never-existing id: the idempotent 200 below is
            # only for "this reaction is already absent" on a live message,
            # and a 200 here would confirm that a deleted id once existed.
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Message not found"}},
            )
        except Exception as e:
            exc_name = type(e).__name__
            if "NotFound" in exc_name:
                return SuccessResponse(success=True, message=None)
            elif "Permission" in exc_name:
                logger.warning(
                    f"User {current_user.user_id} denied permission to remove reaction on message {mid}"
                )
                raise HTTPException(
                    status_code=403,
                    detail={"error": {"code": 403, "message": "Access denied"}},
                )
            elif "Blocked" in exc_name:
                raise HTTPException(
                    status_code=403,
                    detail={
                        "error": {
                            "code": 403,
                            "message": "Cannot react to this message",
                        }
                    },
                )
            elif "Invalid" in exc_name:
                # M5: removing a malformed/legacy-now-invalid emoji is a CLIENT
                # error, mirroring the PUT handler's Invalid mapping instead of
                # falling through to a 500 with exc_info logging.
                raise HTTPException(
                    status_code=400,
                    detail={"error": {"code": 400, "message": "Invalid emoji"}},
                )

            logger.error(
                f"Failed to remove reaction from message {mid} for user {current_user.user_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Failed to remove reaction"}},
            )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Unexpected error in remove_reaction for message {message_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.delete(
    "/channels/{channel_id}/messages/{message_id}/reactions",
    response_model=SuccessResponse,
    summary="Clear all reactions",
    responses={
        400: {
            "model": ErrorResponse,
            "description": "Invalid message ID or channel ID",
        },
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {
            "model": ErrorResponse,
            "description": "Not authorized to clear reactions",
        },
        500: {"model": ErrorResponse, "description": "Internal server error"},
        503: {"model": ErrorResponse, "description": "Reactions module not available"},
    },
)
async def clear_reactions(
    channel_id: str,
    message_id: str,
    request: Request,
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    """
    Remove all reactions from a message.

    Emits MESSAGE_REACTION_REMOVE_ALL to connected clients so reaction
    pills update live without a refresh.
    """
    # A bot token's ``user_id`` is its human owner: reject it before the
    # owner-scoped rate-limit bucket is charged below.
    require_user_token(current_user)
    rl_result = await ratelimit.acheck_rate_limit(
        user_id=current_user.user_id,
        route="DELETE /reactions/all",
        is_internal=getattr(request.state, "is_internal", False),
    )
    if not rl_result.allowed:
        raise HTTPException(
            status_code=429,
            detail={
                "error": {
                    "code": 429,
                    "message": f"Rate limited. Try again in {rl_result.retry_after}s",
                }
            },
            headers={"Retry-After": str(rl_result.retry_after)},
        )

    reactions = api.get_reactions()
    if not reactions:
        raise HTTPException(
            status_code=503,
            detail={
                "error": {"code": 503, "message": "Reactions module not available"}
            },
        )

    try:
        mid = parse_id(message_id, "message_id")
        cid = parse_id(channel_id, "channel_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid message or channel ID"}},
        )

    # Validate the message actually belongs to this channel BEFORE any write
    # or event emission.
    real_cid = _validate_message_in_channel(reactions, mid, cid)

    # Fail closed: clearing all reactions requires view access to the channel.
    _require_channel_view(reactions, current_user.user_id, mid, "clear reactions on")

    try:
        reactions.remove_all_reactions(current_user.user_id, mid)
    except Exception as e:
        exc_name = type(e).__name__
        if "NotFound" in exc_name:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Message not found"}},
            )
        if "Forbidden" in exc_name or "Permission" in exc_name:
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": 403,
                        "message": "Not authorized to clear reactions",
                    }
                },
            )
        logger.error(f"Failed to clear reactions for message {mid}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Failed to clear reactions"}},
        )

    # Audit the successful clear-all. The actor is the identity the server
    # authenticated for this request; the target is the affected message.
    log_admin_mutation(
        request,
        int(current_user.user_id),
        "reactions.clear_all",
        "message",
        target_id=mid,
        details={"channel_id": real_cid},
    )

    _invalidate_reaction_read_cache()

    from src.core.events.gateway_emit import emit_message_reaction_remove_all

    emit_message_reaction_remove_all(
        channel_id=real_cid,
        message_id=mid,
        actor_id=current_user.user_id,
    )
    return SuccessResponse(success=True, message=None)


@router.get(
    "/channels/{channel_id}/messages/{message_id}/reactions/{emoji:path}",
    response_model=List[ReactionUserResponse],
    summary="Get reaction users",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid message ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Message not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_reaction_users(
    channel_id: str,
    message_id: str,
    emoji: str,
    limit: int = Query(default=50, ge=1, le=100),
    after: Optional[str] = Query(default=None, max_length=64),
    current_user: TokenInfo = Depends(get_current_user),
) -> List[ReactionUserResponse]:
    """
    Get users who reacted with an emoji.

    Returns a list of users who added the specified reaction.
    """
    reactions = api.get_reactions()
    if not reactions:
        logger.error("Reactions module not available")
        raise HTTPException(
            status_code=500,
            detail={
                "error": {"code": 500, "message": "Reactions module not available"}
            },
        )

    try:
        try:
            mid = parse_id(message_id, "message_id")
        except (ValueError, TypeError):
            logger.warning(
                f"Invalid message ID format for reaction users: {message_id}"
            )
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid message ID"}},
            )

        # The channel id is part of this route's authorization scope, so it
        # must be parsed by the same ASCII snowflake gate as every other
        # reaction route. It used to be accepted verbatim and then ignored.
        try:
            cid = parse_id(channel_id, "channel_id")
        except (ValueError, TypeError):
            logger.warning(
                f"Invalid channel ID format for reaction users: {channel_id}"
            )
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid channel ID"}},
            )

        try:
            # ``after`` is a user-id pagination cursor, so it must pass the
            # same ASCII-only snowflake gate as ``message_id`` above. Bare
            # ``int()`` accepted Unicode digit homoglyphs ("٤٢", "４２"), PEP
            # 515 underscores ("1_2" -> 12), negatives and values past
            # 2**63-1. Those then reached the ``user_id > ?`` cursor predicate
            # with a different meaning than the raw token, and a value above
            # the SQLite INTEGER range raised an OverflowError at bind time
            # (surfacing as a 500), so the same bytes were interpreted
            # differently by the boundary and the manager. Route the cursor
            # through the shared bounded parser so validation and consumption
            # agree. Keep the lower bound at 0 to preserve the historical
            # "0 means no cursor" behaviour.
            after_id = (
                bounded_int(after, "after", minimum=0, maximum=SNOWFLAKE_MAX)
                if after
                else None
            )
        except (ValueError, TypeError):
            logger.warning(f"Invalid 'after' ID format for reaction users: {after}")
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid after ID"}},
            )

        try:
            # URL decode the emoji to match how it is stored (add/remove
            # decode on the server side; the client sends it encoded).

            decoded_emoji = _validated_emoji(emoji)

            # Live object-level authorization before any cached roster read.
            # The production manager always exposes this gate; the guard keeps
            # lightweight test stubs (whose get_reaction_users still performs
            # its own participant check) working with an interface they never
            # implemented.
            gate = getattr(reactions, "can_access_message", None)
            if gate is not None and not gate(current_user.user_id, mid):
                raise MessageNotFoundError("Message not found")

            # Never trust the URL channel id: verify the message really lives
            # in it, exactly as the add/remove/clear routes do.
            if hasattr(reactions, "resolve_message_channel"):
                _validate_message_in_channel(reactions, mid, cid)

            users = reactions.get_reaction_users(
                user_id=current_user.user_id,
                message_id=mid,
                emoji=decoded_emoji,
                limit=limit,
                after_user_id=after_id,
            )

            return [
                ReactionUserResponse(
                    user_id=SnowflakeID(u.user_id), reacted_at=u.reacted_at
                )
                for u in users
            ]
        except HTTPException:
            # _validate_message_in_channel already produced the right status.
            raise
        except Exception as e:
            exc_name = type(e).__name__
            if "NotFound" in exc_name:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Message not found"}},
                )

            logger.error(
                f"Failed to fetch reaction users for message {mid}: {e}", exc_info=True
            )
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {
                        "code": 500,
                        "message": "Failed to fetch reaction users",
                    }
                },
            )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Unexpected error in get_reaction_users for message {message_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/channels/{channel_id}/messages/{message_id}/reactions",
    response_model=List[ReactionResponse],
    summary="Get reactions",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid message ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Message not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_reactions(
    channel_id: str,
    message_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> List[ReactionResponse]:
    """
    Get all reactions on a message.

    Returns a list of all emoji reactions with counts.
    """
    reactions = api.get_reactions()
    if not reactions:
        logger.error("Reactions module not available")
        raise HTTPException(
            status_code=500,
            detail={
                "error": {"code": 500, "message": "Reactions module not available"}
            },
        )

    try:
        try:
            mid = parse_id(message_id, "message_id")
        except (ValueError, TypeError):
            logger.warning(f"Invalid message ID format for reactions: {message_id}")
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid message ID"}},
            )

        try:
            # Live authz gate on EVERY request, before the cache lookup: a
            # viewer who lost channel access must not receive a warm body.
            if not reactions.can_access_message(current_user.user_id, mid):
                raise MessageNotFoundError("Message not found")

            data = await _load_reactions(message_id=mid, current_user=current_user)
            return [ReactionResponse.model_validate(item) for item in data]
        except Exception as e:
            exc_name = type(e).__name__
            if "NotFound" in exc_name:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Message not found"}},
                )

            logger.error(
                f"Failed to fetch reactions for message {mid}: {e}", exc_info=True
            )
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {
                        "code": 500,
                        "message": "Failed to fetch reactions",
                    }
                },
            )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Unexpected error in get_reactions for message {message_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
