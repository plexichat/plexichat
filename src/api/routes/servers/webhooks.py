from typing import List
from fastapi import APIRouter, HTTPException, Depends, Query

import src.api as api
from src.api.middleware.authentication import get_current_user, TokenInfo

# Bot credentials carry their human owner's ``user_id`` (the bot account
# lives in ``account_id``). Listing webhooks authorizes against that owner's
# server roles, so only a real user credential may act as the owner here --
# matching every handler in the webhook management router.
from src.api.routes.users.helpers import require_user_token
from src.api.schemas.servers import WebhookResponse
from src.api.schemas.common import SnowflakeID, ErrorResponse
from src.core.security.hardening import parse_id

# Non-admin list reads echo the stored webhook ``name`` verbatim; scrub
# a credential pasted into an older row so it cannot reach a regular user.
from src.core.telemetry.scrubbing import redact_secrets

import utils.logger as logger

router = APIRouter()

# Listing is a bounded page, not "every webhook row for this server".
MAX_SERVER_WEBHOOKS_PAGE = 100
MAX_SERVER_WEBHOOKS_OFFSET = 100_000


@router.get(
    "/{server_id}/webhooks",
    response_model=List[WebhookResponse],
    summary="List server webhooks",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid server ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Server not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_server_webhooks(
    server_id: str,
    current_user: TokenInfo = Depends(get_current_user),
    limit: int = Query(50, ge=1, le=MAX_SERVER_WEBHOOKS_PAGE),
    offset: int = Query(0, ge=0, le=MAX_SERVER_WEBHOOKS_OFFSET),
) -> List[WebhookResponse]:
    require_user_token(current_user)
    webhooks_mod = api.get_webhooks()
    if not webhooks_mod:
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Webhooks module not available"}},
        )

    try:
        try:
            sid = parse_id(server_id, "server ID")
        except (ValueError, TypeError):
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid server ID"}},
            )

        webhooks = webhooks_mod.get_server_webhooks(
            current_user.user_id, sid, limit=limit, offset=offset
        )
        return [
            WebhookResponse(
                id=SnowflakeID(w.id),
                channel_id=SnowflakeID(w.channel_id),
                server_id=SnowflakeID(w.server_id),
                creator_id=SnowflakeID(w.creator_id)
                if getattr(w, "creator_id", 0)
                else None,
                name=redact_secrets(w.name),
                avatar_url=w.avatar_url,
                created_at=w.created_at,
            )
            for w in (webhooks or [])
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
            f"Failed to get webhooks for server {server_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
