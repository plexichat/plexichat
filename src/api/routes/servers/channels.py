from typing import List, Dict, Any
from fastapi import APIRouter, HTTPException, Depends, Query

import src.api as api
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.routes.users.helpers import authenticated_cache_key, require_user_token
from src.api.schemas.servers import (
    ChannelResponse,
    ChannelCreateRequest,
    InviteResponse,
)
from src.api.schemas.common import SnowflakeID, ErrorResponse
from src.core.database import (
    invalidate_server_channels,
    invalidate_pattern,
    cached,
)
from src.core.servers.models import ChannelType
from src.core.servers.exceptions import (
    ChannelTypeError,
    InvalidChannelNameError,
    InvalidChannelSettingError,
)
from src.core.security.hardening import parse_id

import utils.logger as logger
from .helpers import _channel_to_response

router = APIRouter()


def _invalidate_channel_listing_cache() -> None:
    """Clear the API-layer channel list cache after a channel mutation.

    ``invalidate_server_channels()`` only targets the manager's ``channels`` /
    ``server_channels`` namespaces; it does not match the ``server_channels_api``
    prefix used by ``get_server_channels`` below. Without an explicit clear the
    newly created channel stays absent from every member's cached response until
    the 30s TTL expires.
    """
    invalidate_pattern("server_channels_api:*")


def _require_channel_list_access(
    server_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> None:
    """Live membership gate for the cached channel-list GET.

    ``get_server_channels`` enforces membership via ``servers_mod.get_channels``
    inside its ``@cached`` body. On a warm hit that body never runs, so a member
    removed by a path with no API-layer eviction (automod, an admin path or a
    bot calling the core manager) kept reading a still-warm 200 listing the
    channels they could see before the revocation, for the whole TTL. FastAPI
    resolves dependencies before entering the endpoint, and therefore before
    the ``@cached`` wrapper reads the cache, so enforcing membership here keeps
    authorization live on every request while the expensive fetch stays
    memoized. Error mapping mirrors the cached body; a failing probe must fail
    closed, never fall through to a hit.
    """
    servers_mod = api.get_servers()
    if not servers_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Servers module not available"}},
        )
    try:
        sid = parse_id(server_id, "server ID")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid server ID"}},
        )
    try:
        member = servers_mod.get_member(sid, current_user.user_id)
    except HTTPException:
        raise
    except Exception as exc:
        logger.error(
            "Membership check failed for channel list read of server %s: %s",
            server_id,
            exc,
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={
                "error": {
                    "code": 500,
                    "message": "Failed to verify server membership",
                }
            },
        ) from exc
    if not member:
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": 403, "message": "Access denied"}},
        )


@router.get(
    "/{server_id}/channels",
    response_model=List[ChannelResponse],
    summary="List server channels",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid server ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Server not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
# The channel list is permission-filtered per ``current_user.user_id``. A bot
# token carries its owner's ``user_id`` (the bot's own id is in ``account_id``),
# so with the default key builder it replayed the owner's warm
# ``server_channels_api:...:TokenInfo:<uid>`` entry on a cache hit and read the
# owner's channel visibility on a miss. Reject bots before any lookup and
# partition the cache by credential: bots get their own namespace so a warm
# owner entry can never be served on a hit (the body guard only runs on misses),
# while user tokens keep the legacy key layout so ``server_channels_api:*``
# invalidation globs still match.
# The loader is the whole permission-filtered tree (server probe, channel
# query, batch permission evaluation, notification stamping) and the 30 s TTL
# re-expires while a client is navigating, so a burst of components opening the
# same server would each recompute it. Coalesce concurrent misses for the same
# credential-partitioned key into one load; the other callers await its result.
@cached(
    ttl=30,
    prefix="server_channels_api",
    key_builder=authenticated_cache_key("server_channels_api"),
    single_flight=True,
)
def get_server_channels(
    server_id: str,
    current_user: TokenInfo = Depends(get_current_user),
    _channel_list_access_gate: None = Depends(_require_channel_list_access),
) -> List[ChannelResponse]:
    require_user_token(current_user)
    servers_mod = api.get_servers()
    if not servers_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Servers module not available"}},
        )

    try:
        try:
            sid = parse_id(server_id, "server ID")
        except (ValueError, TypeError):
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid server ID"}},
            )

        if not servers_mod.server_exists(sid):
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Server not found"}},
            )

        channels = servers_mod.get_channels(current_user.user_id, sid)
        if channels is None:
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Failed to fetch channels"}},
            )
        # Stamp the caller's effective per-channel mute onto each row in
        # one bulk read. Unavailable notification storage must not break
        # the channel list: fall back to unmuted defaults.
        overrides_by_channel = {}
        try:
            notif_mod = api.get_notifications()
            getter = getattr(notif_mod, "get_channel_overrides_for_user", None)
            if callable(getter):
                overrides = getter(current_user.user_id)
                if isinstance(overrides, (list, tuple)):
                    for override in overrides:
                        cid = getattr(override, "channel_id", None)
                        if cid is not None:
                            overrides_by_channel[str(cid)] = override
        except Exception:
            overrides_by_channel = {}
        return [
            _channel_to_response(
                c, notification_override=overrides_by_channel.get(str(c.id))
            )
            for c in channels
        ]
    except HTTPException:
        raise
    except Exception as e:
        exc_name = type(e).__name__
        if "NotFound" in exc_name:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Server not found"}},
            )
        elif "Access" in exc_name:
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": 403, "message": "Access denied"}},
            )

        logger.error(
            f"Failed to fetch channels for server {server_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/{server_id}/channels",
    response_model=ChannelResponse,
    summary="Create channel",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid server ID or data"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Server not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def create_server_channel(
    server_id: str,
    body: ChannelCreateRequest,
    current_user: TokenInfo = Depends(get_current_user),
) -> ChannelResponse:
    # A bot token's user_id is its human owner; creating a channel passes
    # that id to servers_mod.create_channel, which grants the owner's
    # manage-channels authority. Refuse the delegated credential up front.
    # Channel creation is bound to a human account. A bot token carries its
    # owner's user_id, so without this live guard it could create channels
    # on the owner's server using the owner's manage-channels authority.
    require_user_token(current_user)

    servers_mod = api.get_servers()
    if not servers_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Servers module not available"}},
        )

    try:
        sid = parse_id(server_id, "server ID")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid server ID"}},
        )

    kwargs: Dict[str, Any] = {
        "user_id": current_user.user_id,
        "server_id": sid,
        "name": body.name,
    }
    type_val = getattr(body, "channel_type", None) or getattr(body, "type", None)
    if type_val:
        type_str = type_val.lower()
        try:
            kwargs["channel_type"] = ChannelType(type_str)
        except ValueError:
            kwargs["channel_type"] = ChannelType.TEXT

    if body.topic:
        kwargs["topic"] = body.topic
    if body.category_id:
        kwargs["category_id"] = int(body.category_id)
    if body.nsfw is not None:
        kwargs["nsfw"] = body.nsfw
    if body.slowmode_seconds is not None:
        kwargs["slowmode_seconds"] = body.slowmode_seconds
    if body.read_receipts_enabled is not None:
        kwargs["read_receipts_enabled"] = body.read_receipts_enabled

    try:
        channel = servers_mod.create_channel(**kwargs)
        invalidate_server_channels(sid)
        _invalidate_channel_listing_cache()

        response = _channel_to_response(channel)

        import asyncio

        async def dispatch_channel_create():
            try:
                from src.api.websocket import get_dispatcher, is_setup as ws_is_setup
                from src.core.events.models import Event
                from src.core.events.types import EventType

                if ws_is_setup():
                    dispatcher = get_dispatcher()
                    # SECURITY: CHANNEL_CREATE carries the full channel
                    # representation (name, topic, nsfw, ...). The raw
                    # get_member_user_ids(sid) fan-out delivered that payload
                    # to *every* member of the server, including members who
                    # cannot view a restricted/private channel. Scope to the
                    # channel's actual viewers (channels.view) via the shared
                    # resolver, which fails closed -- the same audience used
                    # by CHANNEL_UPDATE/CHANNEL_DELETE.
                    from src.core.events.gateway_emit import (
                        resolve_channel_event_recipients,
                    )
                    from src.api.routes.channels.helpers import bounded_bulk_batch

                    user_ids = bounded_bulk_batch(
                        resolve_channel_event_recipients(
                            channel.id,
                            guild_id=sid,
                            actor_id=current_user.user_id,
                        ),
                        "user_ids",
                    )

                    if user_ids:
                        event = Event(
                            event_type=EventType.CHANNEL_CREATE,
                            data=response.model_dump(),
                            server_id=sid,
                            channel_id=channel.id,
                        )
                        await dispatcher.dispatch_event(event, user_ids)
            except Exception as e:
                logger.debug(f"Failed to broadcast CHANNEL_CREATE: {e}")

        asyncio.create_task(dispatch_channel_create())

        return response
    except HTTPException:
        raise
    except TypeError as e:
        if "unexpected keyword argument" in str(e):
            try:
                channel = servers_mod.create_channel(
                    user_id=current_user.user_id, server_id=sid, name=body.name
                )
                invalidate_server_channels(sid)
                _invalidate_channel_listing_cache()
                return _channel_to_response(channel)
            except Exception as inner_e:
                logger.error(
                    f"Failed to create channel in server {server_id} (fallback): {inner_e}",
                    exc_info=True,
                )
                raise HTTPException(
                    status_code=500,
                    detail={"error": {"code": 500, "message": str(inner_e)}},
                )

        logger.error(
            f"Failed to create channel in server {server_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
    except Exception as e:
        exc_name = type(e).__name__
        if "NotFound" in exc_name:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Server not found"}},
            )
        elif "Permission" in exc_name:
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": 403, "message": "Access denied"}},
            )
        elif isinstance(
            e,
            (
                InvalidChannelNameError,
                InvalidChannelSettingError,
                ChannelTypeError,
            ),
        ):
            # Malformed channel data is a client error (the docs list 400
            # "Invalid server ID or channel data"). These used to fall
            # through to the generic 500 below, so a blank or
            # punctuation-only name looked like a server fault.
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid channel data"}},
            )

        logger.error(
            f"Failed to create channel in server {server_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/{server_id}/invites",
    response_model=List[InviteResponse],
    summary="List server invites",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid server ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Server not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_server_invites(
    server_id: str,
    # SECURITY: srv_invites is attacker-growable -- expired-but-unrevoked
    # rows are never reaped and the creation quota counts only live
    # (unexpired) invites -- and this route loaded/serialized every
    # invite plus a bulk inviter lookup over all of them. Bound page
    # size and walk depth; internal no-limit callers are unchanged.
    limit: int = Query(200, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
    current_user: TokenInfo = Depends(get_current_user),
) -> List[InviteResponse]:
    servers_mod = api.get_servers()
    if not servers_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Servers module not available"}},
        )

    try:
        try:
            sid = parse_id(server_id, "server ID")
        except (ValueError, TypeError):
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid server ID"}},
            )

        invites = servers_mod.get_invites(
            current_user.user_id, sid, limit=limit, offset=offset
        )

        # Enrich invites with inviter public info so clients can render the
        # creator's name instead of "Unknown".
        inviter_map = {}
        inviter_ids = {
            int(inv.inviter_id)
            for inv in (invites or [])
            if getattr(inv, "inviter_id", None) is not None
        }
        if inviter_ids:
            auth_mod = api.get_auth()
            if auth_mod:
                try:
                    from ..users import _public_users_map

                    inviter_map = _public_users_map(auth_mod, inviter_ids)
                except Exception as ue:
                    logger.debug(f"Failed to enrich invite inviters: {ue}")

        return [
            InviteResponse(
                code=inv.code,
                server_id=SnowflakeID(inv.server_id),
                channel_id=SnowflakeID(inv.channel_id)
                if hasattr(inv, "channel_id")
                else None,
                inviter_id=SnowflakeID(inv.inviter_id)
                if hasattr(inv, "inviter_id")
                else None,
                inviter=inviter_map.get(
                    int(inv.inviter_id)
                    if getattr(inv, "inviter_id", None) is not None
                    else -1
                ),
                uses=getattr(inv, "uses", 0),
                max_uses=getattr(inv, "max_uses", 0),
                max_age=getattr(inv, "max_age", 86400),
                temporary=getattr(inv, "temporary", False),
                created_at=getattr(inv, "created_at", 0),
                expires_at=getattr(inv, "expires_at", None),
            )
            for inv in (invites or [])
        ]
    except HTTPException:
        raise
    except Exception as e:
        exc_name = type(e).__name__
        if "NotFound" in exc_name:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Server not found"}},
            )
        elif "Permission" in exc_name:
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": 403, "message": "Access denied"}},
            )

        logger.error(
            f"Failed to fetch invites for server {server_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
