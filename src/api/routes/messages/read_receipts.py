"""
Read receipt routes - Message acknowledgment and unread counts.
"""

from src.core.security.hardening import parse_id

from typing import Any, Optional, Dict, List, NoReturn
from fastapi import APIRouter, HTTPException, Depends, Query, Request
from starlette.concurrency import run_in_threadpool

from src.api.request_guards import read_body_capped

import src.api as api
import utils.logger as logger
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.routes.users.helpers import authenticated_cache_key, require_user_token
from src.api.schemas.messages import (
    UnreadCountResponse,
    AllUnreadCountsResponse,
    AckResponse,
    LastReadResponse,
    MarkUnreadRequest,
    MarkUnreadResponse,
    BulkReadResponse,
)
from src.api.schemas.common import SnowflakeID, ErrorResponse, SuccessResponse
from src.core.bounded_tasks import BoundedTaskRegistry
from src.core.database import cached
from src.core.database.cache.request_local import coalesced_cache_get
from src.core.servers.exceptions import (
    ServerNotFoundError,
    ChannelNotFoundError,
    ChannelAccessDeniedError,
    PermissionDeniedError,
)
from .helpers import require_snowflake

router = APIRouter(tags=["Messages"])

# Read receipts are the highest-frequency fan-out after typing: every message a
# user reads emits one MESSAGE_ACK, and the bulk route fans out one event per
# marked channel. The broadcast is detached so the ack response never waits on
# recipient resolution, but an uncapped burst (a client scrolling through many
# channels, or a slow dispatcher) would grow one task per event without limit.
# The shared registry keeps strong references, reaps finished tasks (retrieving
# their outcome) and sheds past a hard cap -- receipts are best-effort and the
# next ack re-sends the cursor.
_read_receipt_tasks = BoundedTaskRegistry("Read receipt ack")

# The bulk ACK body is a small id->cursor map (at most ``max_channels`` short
# entries). Without an endpoint-level cap, a crafted multi-megabyte JSON object
# is fully parsed and validated into a Python dict before the handler's entry
# count check can reject it. Cap the raw bytes first, the same way the channel
# PATCH route bounds its body.
MAX_BULK_ACK_BODY = 32 * 1024


async def _cap_bulk_ack_body(request: Request) -> None:
    """Reject oversized bulk-ACK bodies before Pydantic parses them."""
    await read_body_capped(request, MAX_BULK_ACK_BODY)


def _read_receipt_channel_key(channel_id: int, user_id: int) -> str:
    """Request-local memo key for a read-receipt channel view resolution."""
    return f"read_receipt:channel:{int(channel_id)}:{int(user_id)}"


def _resolve_read_receipt_channel(servers_mod, channel_id: int, user_id: int):
    """Resolve ``get_channel`` at most once per request for read receipts.

    Every read-receipt route runs the live view gate
    (:func:`_require_read_receipt_channel_view`) and then resolves the same
    ``get_channel(channel_id, user_id)`` again for the linked
    ``conversation_id``. Both steps now share a request-local memo so the
    second is served from a per-request dict instead of another channel-row
    read, membership query and ``channels.view`` walk.

    The memo lives only for this ASGI request (see ``request_local``), is keyed
    by the full (channel, user) identity, and holds exactly the value the
    authoritative resolver returned -- including ``None`` (a miss) -- so it
    never widens a grant. Exceptions are not memoised: a lookup failure still
    propagates to the gate's fail-closed path.
    """
    get_channel = getattr(servers_mod, "get_channel", None)
    if not callable(get_channel):
        return None
    return coalesced_cache_get(
        _read_receipt_channel_key(channel_id, user_id),
        loader=lambda: get_channel(channel_id, user_id),
    )


def _require_read_receipt_channel_view(cid: int, user_id: int, servers_mod) -> None:
    """Fail closed when ``cid`` is a server channel the caller cannot view.

    The read-receipt routes resolve the URL id to a conversation with a
    best-effort ``get_channel(cid, user)`` and otherwise treat the id as a DM
    conversation id. ``get_channel`` returns ``None`` for a genuine DM *and*
    for a channel denied by ``channels.view``; a server channel's linked
    ``conversation_id`` has no channel row at all. Without this gate a member
    denied view on a private channel can pass that linked id as the URL
    ``channel_id`` (an alias for the channel), skip the resolver, and reach the
    participation-only unread/read-state lookup -- server membership is seeded
    as participation regardless of ``channels.view``. Resolve both spellings
    membership-agnostically and require a live view grant on the real backing
    channel. Fails closed on any broken lookup; a genuine DM/group has no
    backing channel and is left to the messaging layer's participation gate.
    """

    def _deny() -> NoReturn:
        # Same 404 as a missing channel, so a restricted channel is not
        # disclosed and the alias cannot be used as an existence oracle.
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Channel not found"}},
        )

    if not servers_mod:
        # The backing-channel/alias lookup cannot be evaluated without the
        # servers module. A private-channel alias can exist in the DB
        # independently of that module, so skipping this gate would let a
        # member denied channels.view reach the participation-only
        # unread/read-state lookup. Deny instead; a wired store with no backing
        # channel still allows a genuine DM below.
        _deny()

    get_channel = getattr(servers_mod, "get_channel", None)
    channel_exists = getattr(servers_mod, "channel_exists", None)
    reverse = getattr(servers_mod, "get_channel_by_conversation", None)

    def _gate_alias() -> None:
        """Gate a linked conversation-id alias of a server channel."""
        if not callable(reverse):
            # Without the reverse lookup the alias cannot be checked; the
            # addressed-id gate above is all that is possible here.
            return
        try:
            backing = reverse(cid)
        except HTTPException:
            raise
        except Exception:
            _deny()
        if backing is None:
            return  # genuine DM/group: participation is the only boundary
        channel_id = (
            backing.get("id")
            if isinstance(backing, dict)
            else getattr(backing, "id", None)
        )
        if channel_id is None or not callable(get_channel):
            _deny()
        try:
            channel_id = int(channel_id)
        except (TypeError, ValueError):
            _deny()
        if channel_id == cid:
            return  # addressed-id gate already checked this exact channel
        try:
            if _resolve_read_receipt_channel(servers_mod, channel_id, user_id) is None:
                _deny()
        except HTTPException:
            raise
        except Exception:
            _deny()

    if not callable(get_channel):
        # No view accessor: never treat a known channel id as a DM.
        if callable(channel_exists):
            try:
                if channel_exists(cid):
                    _deny()
            except HTTPException:
                raise
            except Exception:
                _deny()
        _gate_alias()
        return

    try:
        if _resolve_read_receipt_channel(servers_mod, cid, user_id) is not None:
            return  # live view grant on the addressed id
    except HTTPException:
        raise
    except Exception:
        _deny()

    # No live view grant on the addressed id. It is either a view-denied
    # channel, a view-denied channel's linked-conversation alias, or a DM.
    if callable(channel_exists):
        try:
            if channel_exists(cid):
                _deny()
        except HTTPException:
            raise
        except Exception:
            _deny()  # cannot prove it is NOT a channel: fail closed
    _gate_alias()


# Both bind sets (channel ids + conversation ids) in every batched ``IN``
# query stay under the backend's parameter ceiling even for a huge id list.
_UNREAD_CHANNEL_BINDING_CHUNK = 400


def _bulk_unread_channel_bindings(servers, conversation_ids):
    """Resolve the unread page's membership-agnostic channel bindings in bulk.

    ``_viewer_can_read_conversation`` used to pay one ``channel_exists``
    ``SELECT`` and, on a miss, one ``get_channel_by_conversation`` ``SELECT``
    for EVERY row of ``GET /users/@me/unread``. Both are membership-agnostic
    reads over ``srv_channels`` with no viewer state, so one bounded ``IN``
    query per chunk proves the whole page. Anything the bulk read cannot prove
    -- a channel-id alias (whose verdict still needs the viewer-scoped
    ``get_channel`` on the raw id), a manager-less stub, an uninitialised
    store, malformed rows and transient failures -- is left out of the map so
    the caller keeps the original fail-closed per-row resolver. No verdict is
    widened.
    """
    if servers is None:
        return None
    if getattr(servers, "_setup_complete", True) is False:
        return None
    if not callable(getattr(servers, "channel_exists", None)) or not callable(
        getattr(servers, "get_channel_by_conversation", None)
    ):
        return None
    manager = None
    try:
        manager = servers._get_manager()
    except Exception:
        manager = servers if hasattr(servers, "_db") else None
    db = getattr(manager, "_db", None)
    if db is None or not hasattr(db, "fetch_all"):
        return None

    bindings: Dict[int, Any] = {}
    try:
        for start in range(0, len(conversation_ids), _UNREAD_CHANNEL_BINDING_CHUNK):
            chunk = conversation_ids[start : start + _UNREAD_CHANNEL_BINDING_CHUNK]
            wanted = set(chunk)
            placeholders = ",".join("?" for _ in chunk)
            rows = db.fetch_all(
                "SELECT id, server_id, conversation_id, deleted FROM srv_channels "
                f"WHERE id IN ({placeholders}) "
                f"OR conversation_id IN ({placeholders})",
                tuple(chunk) + tuple(chunk),
            )
            by_channel_id = set()
            by_conversation = {}
            for row in rows or []:
                # Canonical adapters return dict rows; anything else stays
                # unresolved so the per-row gate decides.
                if not isinstance(row, dict):
                    continue
                try:
                    cid = int(row["id"])
                except (TypeError, ValueError, KeyError):
                    continue
                if cid in wanted:
                    by_channel_id.add(cid)
                raw_conv = row.get("conversation_id")
                if raw_conv is None:
                    continue
                try:
                    conv = int(raw_conv)
                except (TypeError, ValueError):
                    continue
                if conv in wanted:
                    by_conversation.setdefault(conv, []).append(row)
            for conv in chunk:
                # ``channel_exists`` reports the channel-id spelling even for
                # a tombstoned row, and that form's server id comes from the
                # viewer-scoped ``get_channel`` on the raw id. Keep it verbatim
                # in the per-row resolver.
                if conv in by_channel_id:
                    continue
                exact = []
                for row in by_conversation.get(conv) or []:
                    if row.get("deleted"):
                        continue
                    try:
                        match_conv = int(row["conversation_id"])
                    except (TypeError, ValueError, KeyError):
                        continue
                    if match_conv == conv:
                        exact.append(row)
                if not exact:
                    bindings[conv] = None  # genuine DM/group: no gate
                    continue
                row = exact[0]
                try:
                    channel_id = int(row["id"])
                    server_id = int(row["server_id"])
                except (TypeError, ValueError, KeyError):
                    bindings[conv] = False  # fail closed
                    continue
                # Keep the authoritative row alongside the ids: the per-row
                # gate can then prove membership/view without re-reading the
                # same srv_channels row (see _viewer_can_read_channel).
                bindings[conv] = (channel_id, server_id, row)
    except Exception as exc:
        logger.debug(f"unread-count channel binding batch failed: {exc}")
        return None
    return bindings


def _warm_unread_permissions(servers, user_id, bindings):
    """Resolve the page's channel permission maps once per server.

    ``_viewer_can_read_channel`` asks a channel-scoped question per row, and a
    cold channel re-runs the whole server/member context (owner, member, role
    rows, channel overrides) for every channel of the page. The batch resolver
    used by the channel listing does that context once per server and applies
    each channel's overrides with set-based queries, warming the exact
    per-channel entries the per-row gate reads back. This is best-effort
    warming only: the per-row gate below stays authoritative and fails
    closed, so a batch failure or refusal can cost queries but never widen
    access.
    """
    if servers is None or not bindings:
        return
    try:
        manager = servers._get_manager()
    except Exception:
        manager = servers
    # The public facade delegates to the internal ServerManager, which owns
    # the role handler; look on the object and one level of delegation.
    role_handler = getattr(manager, "role_handler", None)
    if role_handler is None:
        role_handler = getattr(getattr(manager, "_manager", None), "role_handler", None)
    batch = getattr(role_handler, "get_permissions_batch", None)
    if not callable(batch):
        return
    grouped: Dict[int, List[int]] = {}
    for gate in bindings.values():
        if not isinstance(gate, tuple) or len(gate) < 2:
            continue
        channel_id, server_id = gate[0], gate[1]
        if channel_id is None or server_id is None:
            continue
        try:
            grouped.setdefault(int(server_id), []).append(int(channel_id))
        except (TypeError, ValueError):
            continue
    for server_id, channel_ids in grouped.items():
        try:
            batch(user_id, server_id, channel_ids)
        except Exception:
            continue


def _viewer_can_read_channel(
    user_id: int, channel_id, server_id, servers_mod, channel_row=None
) -> bool:
    """Viewer-specific half of the unread gate, given a proven binding.

    ``get_channel`` (live ``channels.view``) and ``messages.read`` depend on
    the viewer, so they are deliberately NOT folded into the bulk binding
    read. Only the membership-agnostic id-to-channel/server mapping above is
    viewer-independent. Every failure to prove a grant fails closed.

    ``channel_row`` is the authoritative, non-deleted ``srv_channels`` row the
    bulk read already fetched for this exact conversation. When supplied, the
    visibility decision goes through ``channel_row_visible`` -- the documented
    equivalent of ``get_channel``'s membership + ``channels.view`` gate that
    skips its ``SELECT * FROM srv_channels WHERE id = ?`` point read. The
    ``messages.read`` verdict below is unchanged either way.
    """
    row_visible = getattr(servers_mod, "channel_row_visible", None)
    if channel_row is not None and callable(row_visible):
        try:
            if not row_visible(channel_row, user_id):
                return False
        except Exception:
            return False
        if server_id is None:
            server_id = (
                channel_row.get("server_id") if isinstance(channel_row, dict) else None
            )
    else:
        get_channel = getattr(servers_mod, "get_channel", None)
        if callable(get_channel):
            try:
                channel = get_channel(channel_id, user_id)
            except Exception:
                return False
            if channel is None:
                return False
            if server_id is None:
                server_id = (
                    channel.get("server_id")
                    if isinstance(channel, dict)
                    else getattr(channel, "server_id", None)
                )
        elif server_id is None:
            # No view accessor and no server id from the reverse lookup: the live
            # view grant cannot be proven.
            return False

    if not server_id:
        return False

    has_permission = getattr(servers_mod, "has_permission", None)
    if not callable(has_permission):
        return False
    try:
        return bool(has_permission(user_id, server_id, "messages.read", channel_id))
    except Exception:
        return False


def _viewer_can_read_conversation(
    user_id: int, conversation_id: int, servers_mod
) -> bool:
    """Fail-closed viewer gate for one aggregate unread-count row.

    ``messaging.get_unread_count(user)`` is seeded from ``msg_participants``;
    for a server channel, parent-server membership grants participation
    regardless of the per-channel ``messages.read`` grant. Returning such a
    count from ``GET /users/@me/unread`` discloses a private channel's
    existence and unread activity to a viewer who cannot read it. Mirror the
    single-channel unread route's live-view requirement and the recent-chats
    ``messages.read`` gate: resolve the backing server channel from either the
    channel-id or conversation-id spelling, require both a live view grant and
    ``messages.read``, and drop the row on any unproven lookup. Genuine
    DM/group conversations have no backing channel and stay governed by the
    messaging layer's participation boundary.

    This is the original per-row resolver and remains the fallback whenever
    the page-level bulk binding read cannot prove a row.
    """
    if servers_mod is None:
        # Without a servers store a private-channel alias cannot be ruled out;
        # the unwired-dependency invariant requires denying, not skipping.
        return False
    if getattr(servers_mod, "_setup_complete", True) is False:
        # Present but uninitialized: no server-channel store exists in this
        # runtime, so every conversation here is a DM/group.
        return True

    channel_exists = getattr(servers_mod, "channel_exists", None)
    reverse = getattr(servers_mod, "get_channel_by_conversation", None)

    channel_id = None
    server_id = None
    if callable(channel_exists):
        try:
            if channel_exists(conversation_id):
                channel_id = conversation_id
        except Exception:
            return False
    if channel_id is None and callable(reverse):
        try:
            info = reverse(conversation_id)
        except Exception:
            return False
        if isinstance(info, dict):
            channel_id = info.get("id")
            server_id = info.get("server_id")
    if channel_id is None:
        return True  # genuine DM/group: participation is the only boundary

    return _viewer_can_read_channel(user_id, channel_id, server_id, servers_mod)


def _filter_blocked_dm_ack_recipients(actor_id, user_ids, relationships=None):
    """Drop DM read-receipt recipients who have a block with the ACK actor.

    ``MESSAGE_ACK`` is published with an *explicit* recipient list, so the
    gateway router's DM block filter (which only applies to implicit routing)
    never sees it. Without this gate, a blocked pair in a shared DM/group still
    receives each other's read receipts, leaking read/presence activity across
    a block that ``send_message`` already enforces. This mirrors the typing
    route's ``_filter_blocked_dm_recipients`` and the shared gateway emitter's
    ``_dm_participants_without_blocks`` for the same ephemeral event family.

    ``get_all_blocked_ids`` is the authoritative two-way block set. A lookup
    failure fails closed: nobody receives the receipt rather than risking
    delivery to a blocked pair. When no relationship source is wired at all,
    the audience is left unchanged (matching the gateway router's behaviour).
    """
    if not user_ids:
        return user_ids
    if relationships is None:
        from src.core import relationships as rel_module

        if not (
            getattr(rel_module, "_setup_complete", False)
            and getattr(rel_module, "_manager", None) is not None
        ):
            return user_ids
        relationships = rel_module
    try:
        blocked_ids = {int(x) for x in relationships.get_all_blocked_ids(actor_id)}
    except Exception as e:
        logger.debug(f"read receipt DM block lookup failed: {e}")
        return []
    return [uid for uid in user_ids if int(uid) not in blocked_ids]


@router.get(
    "/channels/{channel_id}/messages/unread",
    response_model=UnreadCountResponse,
    summary="Get unread count",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid channel ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Channel not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_unread_count(
    channel_id: str, current_user: TokenInfo = Depends(get_current_user)
) -> UnreadCountResponse:
    """Get unread message count for a channel."""
    # A bot token's user_id is its human owner; the unread count is
    # owner-scoped read state, mirroring the guarded GET /users/@me/unread.
    require_user_token(current_user)
    messaging = api.get_messaging()
    servers_mod = api.get_servers()
    if not messaging:
        raise HTTPException(
            status_code=500,
            detail={
                "error": {"code": 500, "message": "Messaging module not available"}
            },
        )

    try:
        try:
            cid = parse_id(channel_id, "channel_id")
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid channel ID"}},
            )

        # A linked conversation id is accepted as an alias for its server
        # channel. Gate both spellings before the participation-only unread
        # lookup below (participation is every server member).
        _require_read_receipt_channel_view(cid, current_user.user_id, servers_mod)

        # Resolve channel_id to conversation_id for server channels. Only
        # "not a server channel" outcomes may fall back to treating the id as
        # a DM conversation id: swallowing access/permission errors here used
        # to fail OPEN and could route a blocked channel id into the unread
        # lookup. Those now propagate to the 404 mapping below.
        conv_id = cid
        if servers_mod:
            try:
                channel = _resolve_read_receipt_channel(
                    servers_mod, cid, current_user.user_id
                )
                if channel and getattr(channel, "conversation_id", None):
                    conv_id = channel.conversation_id
            except (ServerNotFoundError, ChannelNotFoundError) as channel_error:
                logger.debug(f"read receipt channel resolution failed: {channel_error}")

        counts = await run_in_threadpool(
            messaging.get_unread_count, current_user.user_id, conv_id
        )
        return UnreadCountResponse(
            channel_id=SnowflakeID(channel_id), unread_count=counts.get(conv_id, 0)
        )
    except HTTPException:
        raise
    except Exception as e:
        if isinstance(
            e,
            (
                ServerNotFoundError,
                ChannelNotFoundError,
                ChannelAccessDeniedError,
                PermissionDeniedError,
            ),
        ):
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Channel not found"}},
            )
        logger.error(
            f"Error getting unread count for channel {channel_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/channels/{channel_id}/messages/ack",
    response_model=AckResponse,
    summary="Acknowledge messages",
    responses={
        400: {
            "model": ErrorResponse,
            "description": "Invalid channel ID or message ID",
        },
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        404: {"model": ErrorResponse, "description": "Channel not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def acknowledge_messages(
    channel_id: str,
    message_id: Optional[str] = Query(
        default=None, description="Mark as read up to this message ID"
    ),
    current_user: TokenInfo = Depends(get_current_user),
) -> AckResponse:
    """
    Mark messages as read in a channel (read receipts).

    If message_id is provided, marks all messages up to and including that message as read.
    If not provided, marks all messages in the channel as read.
    """
    # A bot token's user_id is its human owner; read-state writes and the
    # MESSAGE_ACK broadcast must not run under the owner's identity.
    require_user_token(current_user)
    msg_manager = api.get_messaging()
    servers_mod = api.get_servers()

    if not msg_manager:
        raise HTTPException(
            status_code=500,
            detail={
                "error": {"code": 500, "message": "Messaging module not available"}
            },
        )

    try:
        try:
            cid = parse_id(channel_id, "channel_id")
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid channel ID"}},
            )

        # ``message_id`` is a client-supplied optional cursor. Reuse the shared
        # range check so negatives and oversized snowflakes get this route's 400
        # "Invalid message ID" contract. Validate at the request boundary, BEFORE
        # the channel-view gate and voice-channel resolution do any DB lookup: a
        # malformed id is caller input, and gating first let a 404 from a
        # missing/unwired channel mask the 400 and disclose whether the channel
        # exists -- an absent-id oracle that depended on DB state.
        if message_id:
            up_to_id: Optional[int] = require_snowflake(
                message_id, "message_id", "Invalid message ID"
            )
        else:
            up_to_id = None

        # A linked conversation id is accepted as an alias for its server
        # channel. Gate both spellings before mark_read, which only checks
        # participation (every server member, regardless of channels.view).
        _require_read_receipt_channel_view(cid, current_user.user_id, servers_mod)

        # Check if this is a voice channel - voice channels don't have messages to ack
        conv_id = cid  # Default to channel ID (for DMs)
        is_server_channel = False
        current_server_id = None
        if servers_mod:
            try:
                # Use a fast check first
                channel = _resolve_read_receipt_channel(
                    servers_mod, cid, current_user.user_id
                )
                if channel:
                    is_server_channel = True
                    current_server_id = getattr(channel, "server_id", None)
                    # For server channels, use the linked conversation_id
                    if hasattr(channel, "conversation_id") and channel.conversation_id:
                        conv_id = channel.conversation_id

                    channel_type = getattr(channel, "channel_type", None)
                    # Handle both enum and string types
                    channel_type_str = (
                        channel_type.value
                        if channel_type and hasattr(channel_type, "value")
                        else str(channel_type)
                    )
                    if channel_type_str in ("voice", "stage"):
                        # Voice channels don't have messages - return success with 0 marked
                        return AckResponse(success=True, messages_marked=0)
            except Exception as channel_error:
                # If the channel lookup fails, continue with the normal flow.
                logger.debug(
                    f"read receipt voice channel check failed: {channel_error}"
                )

        try:
            from starlette.concurrency import run_in_threadpool
            # messaging.mark_read already validates access internally

            def _mark_read_with_cleanup(uid, cid, mid):
                import src.api as api

                db = api.get_db()
                try:
                    # Use the module-level helper or the manager directly
                    from src.core import messaging

                    # Log settings for debugging
                    try:
                        settings = messaging.get_user_message_settings(uid)
                        logger.info(
                            f"ACK: User {uid} in channel {cid} (conv {conv_id}), read_receipts={settings.read_receipts_enabled}"
                        )
                    except Exception as se:
                        logger.debug(
                            f"ACK: Failed to fetch settings for user {uid}: {se}"
                        )

                    count = messaging.mark_read(uid, cid, mid)
                    logger.info(f"ACK: Marked {count} messages as read for user {uid}")
                    return count
                finally:
                    if db:
                        db.close()

            count = await run_in_threadpool(
                _mark_read_with_cleanup, current_user.user_id, conv_id, up_to_id
            )
        except Exception as e:
            from src.core.messaging.exceptions import (
                ConversationNotFoundError,
                ConversationAccessDeniedError,
            )

            if isinstance(e, HTTPException):
                raise
            if isinstance(
                e, (ConversationNotFoundError, ConversationAccessDeniedError)
            ):
                # Same 404 as the channel-view gate above: a missing
                # conversation and one the caller cannot access must not be
                # distinguishable, or the status code becomes an id oracle.
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Channel not found"}},
                )
            raise

        # Also mark notifications for this channel as read
        notif_mod = api.get_notifications()
        if notif_mod:
            try:
                notif_mod.mark_channel_read(current_user.user_id, cid)
            except Exception as ne:
                logger.debug(
                    f"Failed to mark notifications read for channel {cid}: {ne}"
                )

        # Broadcast read receipt event via WebSocket (fire and forget)

        async def dispatch_ack():
            try:
                from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
                from src.core.events.models import Event
                from src.core.events.types import EventType

                if ws_is_setup():
                    dispatcher = get_dispatcher()
                    user_ids = []

                    if is_server_channel:
                        # Scope to members who can actually VIEW the channel —
                        # a raw server-member list would leak read receipts in
                        # restricted/private channels. The resolver fails closed.
                        try:
                            from src.core.events.gateway_emit import (
                                resolve_channel_event_recipients,
                            )

                            sid = int(current_server_id) if current_server_id else None
                            user_ids = resolve_channel_event_recipients(
                                cid, guild_id=sid
                            )
                            # The resolver scopes server channels by channels.view
                            # only; a blocked pair can still share a server. The
                            # dispatcher takes this explicit audience, so the
                            # router's DM block gate never sees it -- apply the
                            # same two-way gate as the DM path here. A failed
                            # lookup fails closed (empty audience).
                            user_ids = _filter_blocked_dm_ack_recipients(
                                current_user.user_id, user_ids
                            )
                            logger.debug(
                                f"ACK: Server channel {cid} in server {sid} scoped to {len(user_ids)} viewers"
                            )
                        except Exception as e:
                            logger.debug(
                                f"Failed to scope ACK recipients for channel {cid}: {e}"
                            )
                            user_ids = []
                    else:
                        # For DMs/Groups, messaging module is correct
                        try:
                            # Use the manager instance to get participant IDs
                            messaging_instance = msg_manager.get_manager()
                            user_ids = messaging_instance.get_participant_ids(cid)
                            # MESSAGE_ACK is dispatched with an explicit audience,
                            # bypassing the router's DM block filter. Apply the
                            # two-way block gate here so a blocked pair cannot
                            # observe each other's read receipts in a shared DM.
                            user_ids = _filter_blocked_dm_ack_recipients(
                                current_user.user_id, user_ids
                            )
                            logger.debug(
                                f"ACK: DM/Group channel {cid} has {len(user_ids)} participants"
                            )
                        except Exception as e:
                            logger.debug(
                                f"Failed to get messaging participant IDs for ACK: {e}"
                            )
                            # Fail closed: an unresolvable block set must never
                            # widen the audience to a possibly blocked pair.
                            user_ids = []

                    # Always remove current user to avoid echoing back to sender
                    raw_count = len(user_ids)
                    if user_ids:
                        user_ids = [
                            uid
                            for uid in user_ids
                            if int(uid) != int(current_user.user_id)
                        ]

                    if user_ids:
                        event = Event(
                            event_type=EventType.MESSAGE_ACK,
                            data={
                                "channel_id": str(cid),
                                "user_id": str(current_user.user_id),
                                "message_id": str(up_to_id) if up_to_id else None,
                            },
                        )
                        await dispatcher.dispatch_event(event, user_ids)
                        logger.debug(
                            f"Successfully broadcast MESSAGE_ACK for channel {cid} to {len(user_ids)} users (excluded self from {raw_count})"
                        )
                    else:
                        logger.debug(
                            f"No targets found for MESSAGE_ACK in channel {cid} (is_server={is_server_channel}, raw_count={raw_count}, my_id={current_user.user_id})"
                        )
            except Exception as e:
                logger.error(f"Failed to broadcast MESSAGE_ACK: {e}", exc_info=True)

        if count > 0:
            _read_receipt_tasks.spawn(dispatch_ack())

        return AckResponse(success=True, messages_marked=count)
    except HTTPException:
        raise
    except Exception as e:
        if isinstance(
            e,
            (
                ServerNotFoundError,
                ChannelNotFoundError,
                ChannelAccessDeniedError,
                PermissionDeniedError,
            ),
        ):
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Channel not found"}},
            )
        logger.error(
            f"Error acknowledging messages in channel {channel_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


async def _dispatch_message_ack_broadcast(
    *,
    channel_id: int,
    message_id: Optional[int],
    current_user_id: int,
) -> None:
    """Fan out a MESSAGE_ACK event for a channel after read tracking.

    Shared by the single-channel ack and the bulk ack paths so every route
    that marks messages read broadcasts the real-time event other
    participants rely on for live read checkmarks (B4). Best-effort: any
    failure to resolve targets or dispatch is logged and never breaks the
    ack response.
    """
    try:
        from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
        from src.core.events.models import Event
        from src.core.events.types import EventType

        if not ws_is_setup():
            return
        dispatcher = get_dispatcher()

        msg_manager = api.get_messaging()
        servers_mod = api.get_servers()
        user_ids = []
        is_server_channel = False
        server_id = None
        if servers_mod:
            try:
                channel = servers_mod.get_channel(channel_id, current_user_id)
                if channel:
                    is_server_channel = True
                    server_id = getattr(channel, "server_id", None)
            except Exception as channel_error:
                # Fall through to the participant lookup below.
                logger.debug(
                    f"read receipt server channel check failed: {channel_error}"
                )
        try:
            if is_server_channel and server_id is not None:
                # Scope to channel viewers only — a raw server-member list
                # leaks read receipts in restricted/private channels.
                from src.core.events.gateway_emit import (
                    resolve_channel_event_recipients,
                )

                user_ids = resolve_channel_event_recipients(
                    channel_id, guild_id=int(server_id)
                )
            elif msg_manager is not None:
                user_ids = msg_manager.get_manager().get_participant_ids(channel_id)

            # Both branches feed an explicit-audience dispatch, so the router's
            # DM block filter never sees either audience. Apply the two-way gate
            # to BOTH the DM participants and the server-channel viewers: a
            # blocked pair can share a server, and the single-channel route
            # already withholds receipts from them. Fails closed on lookup error.
            if user_ids:
                user_ids = _filter_blocked_dm_ack_recipients(current_user_id, user_ids)
        except Exception as e:
            logger.debug(
                f"Bulk ACK: failed to resolve MESSAGE_ACK targets for {channel_id}: {e}"
            )
            return

        user_ids = [uid for uid in user_ids if int(uid) != int(current_user_id)]
        if not user_ids:
            return

        event = Event(
            event_type=EventType.MESSAGE_ACK,
            data={
                "channel_id": str(channel_id),
                "user_id": str(current_user_id),
                "message_id": str(message_id) if message_id is not None else None,
            },
        )
        await dispatcher.dispatch_event(event, user_ids)
        logger.debug(
            f"Bulk ACK: broadcast MESSAGE_ACK for channel {channel_id} "
            f"to {len(user_ids)} users"
        )
    except Exception as e:
        logger.error(
            f"Bulk ACK: failed to broadcast MESSAGE_ACK for channel {channel_id}: {e}",
            exc_info=True,
        )


@router.post(
    "/channels/ack/bulk",
    response_model=SuccessResponse,
    summary="Bulk acknowledge messages",
    dependencies=[Depends(_cap_bulk_ack_body)],
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        413: {"model": ErrorResponse, "description": "Payload too large"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def acknowledge_messages_bulk(
    body: Dict[str, Optional[str]],
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    """
    Mark messages as read in multiple channels at once.

    Accepts a dictionary mapping channel_id to optional message_id.
    """
    require_user_token(current_user)
    msg_manager = api.get_messaging()
    if not msg_manager:
        raise HTTPException(
            status_code=500,
            detail={
                "error": {"code": 500, "message": "Messaging module not available"}
            },
        )

    max_channels = 100
    if len(body) > max_channels:
        raise HTTPException(
            status_code=400,
            detail={
                "error": {
                    "code": 400,
                    "message": f"Too many channels (max {max_channels})",
                }
            },
        )

    try:
        # Validate the whole bulk map before any mutation: a negative or
        # oversized channel/message id is rejected up front instead of being
        # passed to mark_read and silently swallowed by the per-entry handler.
        parsed_ids = {}
        for channel_id, message_id in body.items():
            cid = require_snowflake(channel_id, "channel_id", "Invalid channel ID")
            mid = (
                require_snowflake(message_id, "message_id", "Invalid message ID")
                if message_id
                else None
            )
            parsed_ids[cid] = mid

        # The bulk path must not be a bypass of the single-channel view gate:
        # a linked conversation id accepted as a channel-id alias would reach
        # mark_read_bulk with only the participation check (every member).
        servers_mod = api.get_servers()
        for cid in parsed_ids:
            _require_read_receipt_channel_view(cid, current_user.user_id, servers_mod)

        # BEFORE: one mark_read() per channel — each ran its own participant,
        # MAX(id), settings, SELECT and executemany round trips. AFTER: a
        # single bulk call resolves and writes all channels with bounded
        # chunking; the loop below only handles best-effort side effects.
        try:
            marked_by_channel = await run_in_threadpool(
                msg_manager.get_manager().mark_read_bulk,
                current_user.user_id,
                list(parsed_ids.items()),
            )
        except Exception as e:
            logger.error(f"Bulk ACK: batched mark_read failed: {e}", exc_info=True)
            raise

        # Clear notifications for every channel that was actually marked in a
        # single owner-scoped bulk pass. The old per-channel loop paid a grouped
        # SELECT + UPDATE + counter-decrement pass per channel (O(N) queries);
        # the MESSAGE_ACK fan-out below stays per channel because each ack
        # targets a different room. Both bulk entry-point spellings are
        # accepted, with the legacy per-channel helper as a last-resort
        # fallback for deployments that expose neither.
        marked_channels = [cid for cid in parsed_ids if marked_by_channel.get(cid)]
        notif_mod = api.get_notifications()
        if marked_channels and notif_mod:
            try:
                bulk_notif_read = getattr(notif_mod, "mark_channels_read_bulk", None)
                if not callable(bulk_notif_read):
                    bulk_notif_read = getattr(notif_mod, "mark_channels_read", None)
                if callable(bulk_notif_read):
                    bulk_notif_read(current_user.user_id, marked_channels)
                else:
                    for cid in marked_channels:
                        notif_mod.mark_channel_read(current_user.user_id, cid)
            except Exception as ne:
                logger.debug(f"Bulk ACK: failed to mark notifications read: {ne}")

        for cid, mid in parsed_ids.items():
            if not marked_by_channel.get(cid):
                continue
            try:
                # Broadcast MESSAGE_ACK so other participants see live read
                # checkmarks (B4).
                _read_receipt_tasks.spawn(
                    _dispatch_message_ack_broadcast(
                        channel_id=cid,
                        message_id=mid,
                        current_user_id=current_user.user_id,
                    )
                )
            except Exception as e:
                logger.warning(f"Bulk ACK: Failed for channel {cid}: {e}")

        return SuccessResponse(success=True, message=None)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Bulk ACK failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/users/@me/unread",
    response_model=AllUnreadCountsResponse,
    summary="Get all unread counts",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
@cached(
    ttl=10,
    prefix="unread_counts_api",
    key_builder=authenticated_cache_key("unread_counts_api"),
    l1_ttl=2,
)
def get_all_unread_counts(
    current_user: TokenInfo = Depends(get_current_user),
) -> AllUnreadCountsResponse:
    """Get unread message counts for all conversations."""
    require_user_token(current_user)
    messaging = api.get_messaging()
    if not messaging:
        raise HTTPException(
            status_code=500,
            detail={
                "error": {"code": 500, "message": "Messaging module not available"}
            },
        )

    try:
        counts = messaging.get_unread_count(current_user.user_id)
        servers_mod = api.get_servers()
        # Aggregate counts are seeded from msg_participants; for a server
        # channel, parent-server membership grants participation regardless of
        # the per-channel messages.read grant. Gate every conversation with the
        # same viewer/read check the single-channel unread route and
        # recent-chats apply, dropping unreadable rows before counting. Fail
        # closed on any unproven lookup while preserving the response shape.
        # Resolve the page's membership-agnostic channel bindings ONCE per
        # bounded chunk instead of paying channel_exists +
        # get_channel_by_conversation for every conversation. The viewer-
        # specific get_channel / messages.read verdict stays per row; ids the
        # bulk read cannot prove keep the original fail-closed resolver.
        parsed_ids = []
        for raw_conv in counts:
            if isinstance(raw_conv, bool):
                continue
            try:
                parsed_ids.append(int(raw_conv))
            except (TypeError, ValueError):
                continue
        bindings = (
            _bulk_unread_channel_bindings(servers_mod, parsed_ids) if parsed_ids else {}
        )
        # Resolve the bound channels' permission maps once per server before
        # the per-row gate; the gate still decides every row on its own.
        _warm_unread_permissions(servers_mod, current_user.user_id, bindings)

        def _unread_visible(raw_conv):
            if bindings is not None and not isinstance(raw_conv, bool):
                try:
                    cid = int(raw_conv)
                except (TypeError, ValueError):
                    cid = None
                if cid is not None and cid in bindings:
                    gate = bindings[cid]
                    if gate is None:
                        return True  # genuine DM/group: no channel gate
                    if gate is False:
                        return False  # unproven binding: fail closed
                    if isinstance(gate, tuple) and len(gate) >= 2:
                        return _viewer_can_read_channel(
                            current_user.user_id,
                            gate[0],
                            gate[1],
                            servers_mod,
                            channel_row=gate[2] if len(gate) >= 3 else None,
                        )
            # Unproven spelling or failed bulk read: the original per-row
            # resolver decides, and it fails closed.
            return _viewer_can_read_conversation(
                current_user.user_id, raw_conv, servers_mod
            )

        counts = {
            conv_id: count
            for conv_id, count in counts.items()
            if _unread_visible(conv_id)
        }
        # Convert int keys to string for JSON
        return AllUnreadCountsResponse(
            unread_counts={str(k): v for k, v in counts.items()}
        )
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Error getting all unread counts for user {current_user.user_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/channels/{channel_id}/messages/last-read",
    response_model=LastReadResponse,
    summary="Get last read position",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Channel not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_last_read(
    channel_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> LastReadResponse:
    """Get the last read message position for the current user in a channel."""
    # A bot token's user_id is its human owner; the last-read position is
    # owner-scoped read state, mirroring the guarded GET /users/@me/unread.
    require_user_token(current_user)
    msg_manager = api.get_messaging()
    servers_mod = api.get_servers()

    if not msg_manager:
        raise HTTPException(
            status_code=500,
            detail={
                "error": {"code": 500, "message": "Messaging module not available"}
            },
        )

    try:
        cid = parse_id(channel_id, "channel_id")
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid channel ID"}},
        )

    # A linked conversation id is an alias for its server channel; gate both
    # spellings before the participation-only last-read lookup below.
    _require_read_receipt_channel_view(cid, current_user.user_id, servers_mod)

    # Resolve to conversation_id
    conv_id = cid
    if servers_mod:
        try:
            channel = _resolve_read_receipt_channel(
                servers_mod, cid, current_user.user_id
            )
            if channel:
                if hasattr(channel, "conversation_id") and channel.conversation_id:
                    conv_id = channel.conversation_id
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Channel not found"}},
            )

    try:
        from starlette.concurrency import run_in_threadpool

        def _get_last_read(uid, cid):
            from src.core import messaging

            return messaging.get_last_read(uid, cid)

        result = await run_in_threadpool(_get_last_read, current_user.user_id, conv_id)
        return LastReadResponse(
            channel_id=SnowflakeID(channel_id),
            last_read_message_id=result.get("last_read_message_id"),
            last_read_at=result.get("last_read_at"),
        )
    except HTTPException:
        raise
    except Exception as e:
        from src.core.messaging.exceptions import (
            ConversationAccessDeniedError,
            ConversationNotFoundError,
        )

        if isinstance(e, (ConversationAccessDeniedError, ConversationNotFoundError)):
            # No access is reported exactly like a missing channel (the
            # channel-view gate above already answers foreign channels with
            # this 404), so neither the status nor the body discloses whether
            # the id exists.
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Channel not found"}},
            )
        logger.error(
            f"Error getting last read position for channel {channel_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/channels/{channel_id}/messages/mark-unread",
    response_model=MarkUnreadResponse,
    summary="Mark messages as unread",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid channel ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Channel not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def mark_unread(
    channel_id: str,
    body: Optional[MarkUnreadRequest] = None,
    current_user: TokenInfo = Depends(get_current_user),
) -> MarkUnreadResponse:
    """Mark messages as unread in a channel."""
    require_user_token(current_user)
    msg_manager = api.get_messaging()
    servers_mod = api.get_servers()

    if not msg_manager:
        raise HTTPException(
            status_code=500,
            detail={
                "error": {"code": 500, "message": "Messaging module not available"}
            },
        )

    try:
        cid = parse_id(channel_id, "channel_id")
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid channel ID"}},
        )

    # A linked conversation id is an alias for its server channel; gate both
    # spellings before the participation-only mark-unread lookup below.
    _require_read_receipt_channel_view(cid, current_user.user_id, servers_mod)

    conv_id = cid
    if servers_mod:
        try:
            channel = _resolve_read_receipt_channel(
                servers_mod, cid, current_user.user_id
            )
            if channel:
                if hasattr(channel, "conversation_id") and channel.conversation_id:
                    conv_id = channel.conversation_id
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Channel not found"}},
            )

    try:
        from starlette.concurrency import run_in_threadpool

        message_id = body.message_id if body else None

        def _mark_unread(uid, cid, mid):
            from src.core import messaging

            return messaging.mark_unread(uid, cid, mid)

        new_count = await run_in_threadpool(
            _mark_unread, current_user.user_id, conv_id, message_id
        )
        return MarkUnreadResponse(success=True, unread_count=new_count)
    except HTTPException:
        raise
    except Exception as e:
        from src.core.messaging.exceptions import (
            ConversationAccessDeniedError as MsgConvDenied,
            ConversationNotFoundError as MsgConvNotFound,
        )

        if isinstance(e, (MsgConvDenied, MsgConvNotFound)):
            # Match the channel-view gate's 404 for a foreign channel: a
            # missing conversation must look identical, not like a 403 that
            # confirms the id exists.
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Channel not found"}},
            )
        logger.error(
            f"Error marking messages unread in channel {channel_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/servers/{server_id}/messages/read-all",
    response_model=BulkReadResponse,
    summary="Mark all channels in a server as read",
    responses={
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Server not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def mark_all_server_read(
    server_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> BulkReadResponse:
    """Mark all channels in a server as read."""
    require_user_token(current_user)
    msg_manager = api.get_messaging()
    servers_mod = api.get_servers()

    if not msg_manager or not servers_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Module not available"}},
        )

    sid = require_snowflake(server_id, "server_id", "Invalid server ID")

    try:
        from starlette.concurrency import run_in_threadpool

        def _mark_all_read(uid, sid):
            from src.core import messaging

            return messaging.mark_all_server_read(uid, sid)

        channels_marked = await run_in_threadpool(
            _mark_all_read, current_user.user_id, sid
        )
        return BulkReadResponse(success=True, channels_marked=channels_marked)
    except Exception as e:
        logger.error(
            f"Error marking all read for server {server_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
