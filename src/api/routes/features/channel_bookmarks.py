from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

import src.api as api
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.common import ErrorResponse, SnowflakeID
from src.core.chat_tracking.channel_bookmarks import (
    ChannelBookmarkLimitError,
    ChannelBookmarkNotFoundError,
    ChannelBookmarkService,
)
from src.core.events.snowflakes import stringify_snowflake_ids
from src.api.routes.users.helpers import require_user_token
from .common import parse_id, raise_bad_request, raise_internal, raise_not_found
import utils.logger as logger

router = APIRouter()


class ChannelBookmarkRequest(BaseModel):
    channel_id: SnowflakeID = Field(..., description="ID of the channel to bookmark")


def _service() -> ChannelBookmarkService:
    servers = api.get_servers()
    if not servers:
        raise_internal("Internal server error")
    return ChannelBookmarkService(api.get_db(), servers)


@router.post(
    "/channel-bookmarks",
    summary="Bookmark a channel",
    responses={
        400: {"model": ErrorResponse},
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
    },
)
async def add_channel_bookmark(
    body: ChannelBookmarkRequest, current_user: TokenInfo = Depends(get_current_user)
):
    require_user_token(current_user)
    channel_id = parse_id(body.channel_id, "channel ID")
    service = _service()
    try:
        bookmark = service.add_bookmark(current_user.user_id, channel_id)
    except ChannelBookmarkLimitError:
        raise_bad_request("Channel shortcut limit reached")
    except ChannelBookmarkNotFoundError:
        # Missing channel and unviewable channel are intentionally identical:
        # bookmarking must not become a channel-existence oracle.
        raise_not_found("Channel not found")
    except Exception:
        logger.error(
            "Channel bookmark add failed for user %s",
            current_user.user_id,
            exc_info=True,
        )
        raise_internal("Internal server error")
    return {"success": True, "bookmark": stringify_snowflake_ids(bookmark or {})}


@router.get(
    "/channel-bookmarks",
    summary="List your channel shortcuts",
    responses={401: {"model": ErrorResponse}},
)
async def list_channel_bookmarks(
    current_user: TokenInfo = Depends(get_current_user),
):
    require_user_token(current_user)
    service = _service()
    try:
        results = service.list_bookmarks(current_user.user_id)
    except Exception:
        logger.error(
            "Channel bookmark list failed for user %s",
            current_user.user_id,
            exc_info=True,
        )
        raise_internal("Internal server error")
    return {
        "bookmarks": stringify_snowflake_ids(results or []),
        "max": service.MAX_CHANNEL_BOOKMARKS_PER_USER,
    }


@router.delete(
    "/channel-bookmarks/{channel_id}",
    summary="Remove a channel shortcut",
    responses={
        400: {"model": ErrorResponse},
        401: {"model": ErrorResponse},
    },
)
async def remove_channel_bookmark(
    channel_id: str, current_user: TokenInfo = Depends(get_current_user)
):
    require_user_token(current_user)
    cid = parse_id(channel_id, "channel ID")
    service = _service()
    try:
        removed = service.remove_bookmark(current_user.user_id, cid)
    except Exception:
        logger.error(
            "Channel bookmark remove failed for user %s",
            current_user.user_id,
            exc_info=True,
        )
        raise_internal("Internal server error")
    # Idempotent delete scoped to the caller: another user's shortcut and a
    # nonexistent one both simply report removed=false.
    return {"success": True, "removed": bool(removed)}
