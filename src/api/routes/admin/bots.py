"""
Admin bot management API routes.

Provides dashboard data and management endpoints for system-wide bot oversight.
"""

from typing import List, Optional
from fastapi import APIRouter, HTTPException, Query, Request, status

from pydantic import BaseModel

from .utils import check_host_restriction, require_admin_permission
from src.api.schemas.common import ErrorResponse, SnowflakeID
from src.core import applications
from src.core.telemetry.scrubbing import redact_secrets
import utils.logger as logger

router = APIRouter(prefix="/bots", tags=["Admin Bots"])

# Free-text columns served by the admin bot readers. Write-time scrubbing only
# protects rows written after it landed; a historical row can still carry a
# pasted credential. Redact these fields on read so a secret never reaches an
# authorized admin response.
_ADMIN_BOT_READ_TEXT_FIELDS = ("name", "application_name", "reason")


class BotStatsResponse(BaseModel):
    """Bot statistics for the admin dashboard."""

    total_applications: int = 0
    total_bots: int = 0
    total_approved: int = 0
    total_pending_requests: int = 0
    total_installations: int = 0
    servers_with_bots: int = 0
    recent_approvals: int = 0
    recent_requests: int = 0


class AdminBotEntry(BaseModel):
    """A bot entry in the admin panel."""

    id: SnowflakeID
    name: str
    owner_id: SnowflakeID
    bot_id: Optional[str] = None
    icon_url: Optional[str] = None
    approved_servers: int = 0
    pending_requests: int = 0
    created_at: int


class AdminBotRequestEntry(BaseModel):
    """A bot request in the admin panel."""

    id: SnowflakeID
    application_id: str
    application_name: str
    server_id: str
    requester_id: SnowflakeID
    reason: Optional[str] = None
    status: str
    created_at: int


@router.get(
    "/stats",
    response_model=BotStatsResponse,
    summary="Get system-wide bot statistics",
    responses={
        401: {"model": ErrorResponse, "description": "Unauthorized"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def admin_bot_stats(
    request: Request,
):
    """Get bot statistics for the admin dashboard."""
    try:
        check_host_restriction(request)
        require_admin_permission(request, "admin.bots.read")
        stats = applications.get_admin_bot_stats()
        return BotStatsResponse(**stats)
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin bot stats error: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/applications",
    response_model=List[AdminBotEntry],
    summary="List all applications for admin",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Unauthorized"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def admin_list_applications(
    request: Request,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=1000000),
):
    """List all applications with bot stats for the admin panel."""
    try:
        check_host_restriction(request)
        require_admin_permission(request, "admin.bots.read")
        rows = applications.get_admin_bot_applications(limit=limit, offset=offset)
        return [
            AdminBotEntry(
                **{
                    key: redact_secrets(value)
                    if key in _ADMIN_BOT_READ_TEXT_FIELDS and isinstance(value, str)
                    else value
                    for key, value in row.items()
                }
            )
            for row in rows
        ]
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin bot applications error: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/requests",
    response_model=List[AdminBotRequestEntry],
    summary="List all bot requests for admin",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Unauthorized"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def admin_list_requests(
    request: Request,
    status_filter: Optional[str] = None,
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0, le=1000000),
):
    """List bot requests for the admin panel."""
    try:
        check_host_restriction(request)
        require_admin_permission(request, "admin.bots.read")
        rows = applications.get_admin_bot_requests(
            status_filter=status_filter, limit=limit, offset=offset
        )
        return [
            AdminBotRequestEntry(
                **{
                    key: redact_secrets(value)
                    if key in _ADMIN_BOT_READ_TEXT_FIELDS and isinstance(value, str)
                    else value
                    for key, value in row.items()
                }
            )
            for row in rows
        ]
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Admin bot requests error: {e}", exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
