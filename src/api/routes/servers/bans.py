from typing import List, Optional
from fastapi import APIRouter, HTTPException, Depends, Query

import src.api as api
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.routes.users.helpers import require_user_token
from src.api.schemas.servers import (
    BanResponse,
    BanCreateRequest,
)
from src.api.schemas.common import SnowflakeID, ErrorResponse, SuccessResponse

import utils.logger as logger
from src.core.security.hardening import parse_id
from src.core.events.gateway_emit import (
    emit_guild_ban_add,
    emit_guild_ban_remove,
    emit_guild_member_remove,
)
from .members import _invalidate_member_access_caches

router = APIRouter()


@router.get(
    "/{server_id}/bans",
    response_model=List[BanResponse],
    summary="List server bans",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid server ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Server not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_server_bans(
    server_id: str,
    # Keep the authenticated actor second: this handler is also invoked
    # directly (tests and internal callers) as
    # ``get_server_bans(server_id, current_user)``. FastAPI resolves every
    # default by name, so the ordering does not affect dependency injection.
    current_user: TokenInfo = Depends(get_current_user),
    # SECURITY: srv_bans is attacker-growable (one row per ban) and this
    # route loaded/serialized the entire list (plus a bulk user lookup
    # over every banned id) on every request. Bound both the page size
    # and how deep a caller may page. Internal no-limit callers are intact.
    limit: int = Query(200, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
) -> List[BanResponse]:
    # A bot token carries its owner's user_id; reject it before any identity-
    # based ban-list lookup so a bot cannot read its owner's moderation data.
    require_user_token(current_user)
    servers_mod = api.get_servers()
    if not servers_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Servers module not available"}},
        )

    try:
        try:
            # Boundary IDs must pass the shared snowflake range guard: bare
            # int() accepted negatives, zero, underscore/Unicode-digit forms
            # and values past 2**63-1, which then reached the core ban lookup
            # (and its cache/event side effects) as if they were real ids.
            sid = parse_id(server_id, "server_id")
        except (ValueError, TypeError):
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid server ID"}},
            )

        bans = servers_mod.get_bans(
            current_user.user_id, sid, limit=limit, offset=offset
        )

        # Enrich bans with the banned user's public info so clients can render
        # real usernames instead of "Unknown User".
        users_map = {}
        user_ids = {
            int(b.user_id)
            for b in (bans or [])
            if getattr(b, "user_id", None) is not None
        }
        if user_ids:
            auth_mod = api.get_auth()
            if auth_mod:
                try:
                    from ..users import _public_users_map

                    users_map = _public_users_map(auth_mod, user_ids)
                except Exception as ue:
                    logger.debug(f"Failed to enrich ban users: {ue}")

        return [
            BanResponse(
                user_id=SnowflakeID(b.user_id),
                user=users_map.get(int(b.user_id)),
                reason=getattr(b, "reason", None),
                banned_by=SnowflakeID(b.banned_by) if hasattr(b, "banned_by") else None,
                banned_at=getattr(b, "created_at", None),
            )
            for b in (bans or [])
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

        logger.error(f"Failed to get bans for server {server_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.put(
    "/{server_id}/bans/{user_id}",
    response_model=SuccessResponse,
    summary="Ban user",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Server or user not found"},
        409: {"model": ErrorResponse, "description": "User is already banned"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def ban_member(
    server_id: str,
    user_id: str,
    body: Optional[BanCreateRequest] = None,
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    # A bot token's user_id is its human owner. Without this guard a narrow-
    # scope bot credential could ban members as its owner in any server the
    # owner manages (or owns outright).
    require_user_token(current_user)
    servers_mod = api.get_servers()
    if not servers_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Servers module not available"}},
        )

    try:
        try:
            sid = parse_id(server_id, "server_id")
            uid = parse_id(user_id, "user_id")
        except (ValueError, TypeError):
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid ID"}},
            )

        reason = body.reason if body else None
        delete_message_days = body.delete_message_days if body else 0

        servers_mod.ban_member(
            current_user.user_id,
            sid,
            uid,
            reason=reason,
            delete_message_days=delete_message_days,
        )
        emit_guild_ban_add(sid, uid, reason=reason)
        # A ban also removes the membership: tell every remaining member so
        # their member lists drop the banned user (GUILD_BAN_ADD is scoped to
        # moderators who can read bans, not to the whole guild).
        emit_guild_member_remove(sid, uid)
        # A ban removes the member; drop cached API responses so the banned
        # user cannot keep reading the roster/channels from a stale 200.
        _invalidate_member_access_caches()
        return SuccessResponse(success=True, message=None)
    except HTTPException:
        raise
    except Exception as e:
        exc_name = type(e).__name__
        if "NotFound" in exc_name:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Server or user not found"}},
            )
        # Authorization refusals are denials, not faults: a moderator
        # outranked by the target (RoleHierarchyError) and an attempt to ban
        # the owner (CannotModifyOwnerError) both match neither "NotFound" nor
        # "Permission", so they used to fall through to the generic 500
        # branch. kick/update-member in this router already answer 403 for
        # them, and the servers-routes error table documents 403.
        elif "Permission" in exc_name or "Hierarchy" in exc_name or "Owner" in exc_name:
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": 403, "message": "Access denied"}},
            )
        # Already banned (BanExistsError) is a conflict, not a fault; the
        # servers-routes error table documents 409 for it.
        elif "Exists" in exc_name:
            raise HTTPException(
                status_code=409,
                detail={"error": {"code": 409, "message": "User is already banned"}},
            )
        elif "NotSupported" in exc_name:
            # H6: message purge on ban is not implemented server-side.
            # Surface an honest 400 (the request asked for something we do
            # not support) instead of a misleading 500-style message.
            raise HTTPException(
                status_code=400,
                detail={
                    "error": {
                        "code": 400,
                        "message": "Message purge on ban is not supported; retry with delete_message_days=0",
                    }
                },
            )

        logger.error(
            f"Failed to ban user {user_id} from server {server_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.delete(
    "/{server_id}/bans/{user_id}",
    response_model=SuccessResponse,
    summary="Unban user",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Server or ban not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def unban_member(
    server_id: str, user_id: str, current_user: TokenInfo = Depends(get_current_user)
) -> SuccessResponse:
    # Same owner-identity confusion as ban_member: the acting user id is the
    # bot owner's, so refuse bot credentials before any server lookup.
    require_user_token(current_user)
    servers_mod = api.get_servers()
    if not servers_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Servers module not available"}},
        )

    try:
        try:
            sid = parse_id(server_id, "server_id")
            uid = parse_id(user_id, "user_id")
        except (ValueError, TypeError):
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid ID"}},
            )

        servers_mod.unban_member(current_user.user_id, sid, uid)
        emit_guild_ban_remove(sid, uid)
        return SuccessResponse(success=True, message=None)
    except HTTPException:
        raise
    except Exception as e:
        exc_name = type(e).__name__
        if "NotFound" in exc_name:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "Ban not found"}},
            )
        # Same denial-vs-fault mapping as the ban handler: unbanning a user
        # ranked equal to or above the actor raises RoleHierarchyError and
        # targeting the owner raises CannotModifyOwnerError. Both match none
        # of the names this chain used to test, so both surfaced as 500.
        elif "Permission" in exc_name or "Hierarchy" in exc_name or "Owner" in exc_name:
            raise HTTPException(
                status_code=403,
                detail={"error": {"code": 403, "message": "Access denied"}},
            )

        logger.error(
            f"Failed to unban user {user_id} from server {server_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
