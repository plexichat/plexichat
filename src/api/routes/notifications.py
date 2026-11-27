"""
Notifications API routes.

Handles user notifications.
"""

import asyncio

import utils.logger as logger
from fastapi import APIRouter, Depends, HTTPException, Query
from starlette.concurrency import run_in_threadpool

import src.api as api
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.routes.users.helpers import require_user_token
from src.api.schemas.notifications import NotificationsResponse, NotificationInfo
from src.api.schemas.common import ErrorResponse, SuccessResponse
from src.core.notifications.exceptions import NotificationNotFoundError
from src.core.security.hardening import HardeningViolation, parse_id
from src.core.database.cache.request_local import coalesced_cache_get
from src.core.telemetry.scrubbing import redact_secrets

router = APIRouter(tags=["Notifications"])

#: Request-local key prefix for the live channel-view verdict. The suffix is the
#: full check identity (viewer, server, channel, permission), so a page of rows
#: from one channel shares one verdict while different channels stay separate.
#: The memo lives only in the ASGI request cache and is bounded by the page size.
_NOTIF_CHANNEL_VIEW_KEY = "notif-live-channel-view:"

#: Snowflake ids are at most 19 decimal digits; bound the raw path
#: segment before parsing so an oversized value cannot reach storage.
MAX_NOTIFICATION_ID_LENGTH = 32


def _parse_notification_id(raw: str) -> int:
    """Parse a notification id as a positive snowflake.

    Bare ``int()`` accepted negatives, zero, values past 2**63-1 and
    forms such as ``1_2``; those reached the notification manager as
    though they were real row ids. Raise ValueError so both routes
    keep their existing 400 contract.
    """
    if len(raw) > MAX_NOTIFICATION_ID_LENGTH or not raw.isdigit():
        raise ValueError("notification id is not a valid snowflake")
    try:
        return parse_id(raw, "notification_id")
    except HardeningViolation as exc:
        raise ValueError(str(exc)) from exc


def _notif_to_response(notif) -> NotificationInfo:
    """Convert core notification model to API response schema."""
    # Determine type and title
    notif_type = "mention"  # Default
    title = "New Notification"

    m_type = getattr(notif.mention_type, "value", str(notif.mention_type))

    if m_type == "user":
        title = "You were mentioned"
    elif m_type == "role":
        title = "Your role was mentioned"
    elif m_type == "everyone" or m_type == "here":
        title = f"@{m_type} mention"

    # Construct link
    link = None
    if notif.server_id and notif.channel_id:
        link = f"/channels/{notif.server_id}/{notif.channel_id}/{notif.message_id}"
    elif notif.conversation_id:
        link = f"/channels/@me/{notif.conversation_id}/{notif.message_id}"

    # Read-time scrub: write-time guards only cover new rows, so a legacy
    # preview carrying a pasted credential must be scrubbed on every read.
    preview = redact_secrets(notif.content_preview or "")

    return NotificationInfo(
        id=str(notif.id),
        type=notif_type,
        title=title,
        content=preview,
        content_preview=preview,
        read=bool(notif.read),
        created_at=notif.created_at,
        link=link,
        sender_id=str(notif.author_id),
    )


def _filter_notifications_by_live_view(notifications, user_id):
    """Drop channel-scoped rows the caller can no longer view (fail closed).

    The list is authorized by the caller's user token and its query is
    owner-scoped, but each row carries a private message content preview and a
    channel deep link. A recipient can lose ``channels.view`` on a channel
    after the notification was created (kick, role revoke, channel override);
    the creation-time and push-delivery checks are snapshots and do not guard
    this read-time serialization. Re-authorize every channel-scoped row LIVE,
    and fail closed when no permission authority is available. DM/group rows
    carry no channel and stay participant-scoped at creation.
    """
    scoped = [
        n
        for n in notifications
        if getattr(n, "server_id", None) is not None
        and getattr(n, "channel_id", None) is not None
    ]
    if not scoped:
        return list(notifications)

    servers = api.get_servers()
    has_permission = getattr(servers, "has_permission", None)
    if not callable(has_permission):
        # Unverifiable audience gets no channel-scoped preview.
        return [
            n
            for n in notifications
            if getattr(n, "server_id", None) is None
            or getattr(n, "channel_id", None) is None
        ]

    allowed = []
    for n in notifications:
        sid = getattr(n, "server_id", None)
        cid = getattr(n, "channel_id", None)
        if sid is None or cid is None:
            allowed.append(n)
            continue
        try:
            # The viewer, server, channel and permission are fixed for every
            # row from the same channel and cannot change mid-request, yet the
            # old path re-ran the live verdict once per row. Coalesce identical
            # checks in the request-local cache; the key carries the full check
            # identity, so no row can borrow another viewer's or channel's
            # answer and a revocation is still seen on the next request.
            key = f"{_NOTIF_CHANNEL_VIEW_KEY}{user_id}:{sid}:{cid}"
            granted = bool(
                coalesced_cache_get(
                    key,
                    loader=lambda: bool(
                        has_permission(user_id, sid, "channels.view", cid)
                    ),
                )
            )
        except Exception:
            granted = False
        if granted:
            allowed.append(n)
    return allowed


@router.get(
    "/users/@me/notifications",
    response_model=NotificationsResponse,
    summary="Get my notifications",
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_notifications(
    limit: int = Query(20, ge=1, le=100),
    unread_only: bool = False,
    current_user: TokenInfo = Depends(get_current_user),
) -> NotificationsResponse:
    """
    Get user notifications.
    """
    require_user_token(current_user)
    notif_mod = api.get_notifications()
    if not notif_mod:
        raise HTTPException(status_code=500, detail="Notification module not available")

    try:
        # total_unread is the EXACT count of unread notification rows for the
        # user (page-independent), so clients can render an accurate badge no
        # matter how many entries fit in `limit`. unread_count keeps its
        # historical mention-counter semantics for existing consumers. Both
        # aggregates come from the same user-scoped read of ``notif_unread`` —
        # fetching them separately was a duplicated query on every listing.
        notifications, unread_totals = await asyncio.gather(
            run_in_threadpool(
                notif_mod.get_notifications,
                current_user.user_id,
                limit=limit,
                unread_only=unread_only,
            ),
            run_in_threadpool(notif_mod.get_unread_totals, current_user.user_id),
        )

        # Read-time, per-item fail-closed view gate: the list query is
        # owner-scoped, but each row must still earn its place in this
        # cross-channel response against a LIVE channels.view grant.
        notifications = _filter_notifications_by_live_view(
            notifications, current_user.user_id
        )
        return NotificationsResponse(
            notifications=[_notif_to_response(n) for n in notifications],
            unread_count=int(getattr(unread_totals, "mention_count", 0) or 0),
            total_unread=int(getattr(unread_totals, "unread_count", 0) or 0),
        )
    except Exception as e:
        logger.error(
            f"Failed to get notifications for user {current_user.user_id}: {e}",
            exc_info=True,
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.put(
    "/users/@me/notifications/read-all",
    response_model=SuccessResponse,
    summary="Mark all notifications as read",
)
async def mark_all_read(
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    """Mark all user notifications as read."""
    require_user_token(current_user)
    notif_mod = api.get_notifications()
    if not notif_mod:
        raise HTTPException(status_code=500, detail="Notification module not available")

    try:
        await run_in_threadpool(notif_mod.mark_all_read, current_user.user_id)
        return SuccessResponse(success=True, message=None)
    except Exception as e:
        logger.error(f"Failed to mark all notifications read: {e}")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.put(
    "/users/@me/notifications/{notification_id}/read",
    response_model=SuccessResponse,
    summary="Mark notification as read",
)
async def mark_read(
    notification_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    """Mark a specific notification as read."""
    require_user_token(current_user)
    notif_mod = api.get_notifications()
    if not notif_mod:
        raise HTTPException(status_code=500, detail="Notification module not available")

    try:
        try:
            nid = _parse_notification_id(notification_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid notification ID")

        notif_mod.mark_notification_read(current_user.user_id, nid)
        return SuccessResponse(success=True, message=None)
    except NotificationNotFoundError:
        raise HTTPException(status_code=404, detail="Notification not found")
    except HTTPException:
        # A 400 raised above for a malformed id must not be re-wrapped as 500.
        raise
    except Exception as e:
        logger.error(f"Failed to mark notification {notification_id} read: {e}")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.delete(
    "/users/@me/notifications/{notification_id}",
    response_model=SuccessResponse,
    summary="Delete a notification",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid notification ID"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        404: {"model": ErrorResponse, "description": "Notification not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def delete_notification(
    notification_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    """Delete a specific notification (removes the row and unread counts).

    The core notification manager already implements the ownership check and
    unread-count bookkeeping (``NotificationManager.delete_notification``),
    but no HTTP endpoint exposed it, so clients could only dismiss
    notifications by marking them read (F13).
    """
    require_user_token(current_user)
    notif_mod = api.get_notifications()
    if not notif_mod:
        raise HTTPException(status_code=500, detail="Notification module not available")

    try:
        try:
            nid = _parse_notification_id(notification_id)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid notification ID")

        notif_mod.delete_notification(current_user.user_id, nid)
        return SuccessResponse(success=True, message=None)
    except NotificationNotFoundError:
        raise HTTPException(status_code=404, detail="Notification not found")
    except HTTPException:
        # A 400 raised above for a malformed id must not be re-wrapped as 500.
        raise
    except Exception as e:
        logger.error(f"Failed to delete notification {notification_id}: {e}")
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
