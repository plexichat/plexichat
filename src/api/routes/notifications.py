"""
Notifications API routes.

Handles user notifications.
"""

import asyncio
import time

import utils.logger as logger
from fastapi import APIRouter, Depends, HTTPException, Query
from starlette.concurrency import run_in_threadpool

import src.api as api
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.routes.users.helpers import require_user_token
from src.api.schemas.notifications import (
    NotificationsResponse,
    NotificationInfo,
    ChannelMuteRequest,
    ChannelNotificationOverrideResponse,
    ALLOWED_CHANNEL_MUTE_DURATIONS_MINUTES,
)
from src.api.schemas.common import ErrorResponse, SuccessResponse
from src.core.notifications.exceptions import NotificationNotFoundError
from src.core.notifications.models import NotificationLevel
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


def _parse_channel_id(raw: str) -> int:
    """Parse a channel id as a positive snowflake (400 on malformed)."""
    if len(raw) > MAX_NOTIFICATION_ID_LENGTH or not raw.isdigit():
        raise ValueError("channel id is not a valid snowflake")
    try:
        return parse_id(raw, "channel_id")
    except HardeningViolation as exc:
        raise ValueError(str(exc)) from exc


def _now_ms() -> int:
    return int(time.time() * 1000)


def _resolve_readable_channel(user_id, channel_id):
    """Return the channel only when the caller can read it, else 404.

    ``servers.get_channel(cid, user_id)`` already applies the view/access
    gate, so an unreadable (private) channel is indistinguishable from a
    missing one: fail closed with 404 instead of confirming existence or
    storing an override the caller could never benefit from.
    """
    servers_mod = api.get_servers()
    if not servers_mod:
        raise HTTPException(status_code=500, detail="Servers module not available")
    get_channel = getattr(servers_mod, "get_channel", None)
    if not callable(get_channel):
        raise HTTPException(status_code=500, detail="Servers module not available")
    try:
        channel = get_channel(channel_id, user_id)
    except Exception as e:
        logger.error(f"Failed to resolve channel {channel_id}: {e}")
        raise HTTPException(status_code=500, detail="Internal server error")
    if channel is None:
        raise HTTPException(status_code=404, detail="Channel not found")
    return channel


def _effective_mute_response(channel_id, override, now_ms=None):
    """Build the effective mute payload from a stored override (or None)."""
    if now_ms is None:
        now_ms = _now_ms()
    level_value = "all"
    muted = False
    muted_until = None
    if override is not None:
        level = getattr(override, "level", NotificationLevel.ALL_MESSAGES)
        level_value = str(getattr(level, "value", level))
        raw_until = getattr(override, "muted_until", None)
        try:
            until_int = int(raw_until) if raw_until is not None else None
        except (TypeError, ValueError):
            until_int = None
        if level_value in ("muted", "nothing") and (
            until_int is None or until_int > now_ms
        ):
            muted = True
            muted_until = until_int
            level_value = "muted"
    return ChannelNotificationOverrideResponse(
        channel_id=str(channel_id),
        muted=muted,
        muted_until=muted_until,
        level=level_value,
    )


def _invalidate_channel_lists():
    """Drop cached channel lists so a fresh fetch shows the new mute."""
    try:
        from src.core.database import invalidate_pattern

        invalidate_pattern("server_channels_api:*")
    except Exception:
        pass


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


# A notifications page spanning many channels used to pay one
# ``has_permission(user, server, 'channels.view', channel)`` walk per distinct
# channel (owner/member/roles/overrides each time), coalesced only when rows
# shared a channel. Resolve every distinct channel on the page with ONE
# bounded ``get_permissions_batch`` call per server -- the same set-based
# source the automod-violation, bookmark and recent-chat gates use -- and let
# this gate read its verdict from that map. Chunking keeps the IN-lists under
# the DB bind ceiling even if a caller supplies more rows than the route cap.
_NOTIF_VIEW_BATCH_CHUNK = 500


def _batch_notifications_channel_view_verdicts(servers, user_id, notifications):
    """Pre-resolve ``channels.view`` verdicts for a page, keyed by (server, channel).

    Returns ``None`` when the bulk resolver is missing or fails, so the caller
    keeps the original per-channel ``has_permission`` path (itself fail
    closed) for alternate servers modules and store outages. A channel the
    batch did not prove (missing/non-dict entry, malformed id) is simply
    absent from the map and likewise falls back to that per-channel check;
    malformed ids never enter the bind list.
    """
    try:
        role_handler = getattr(servers, "role_handler", None)
    except Exception:
        return None
    batch = getattr(role_handler, "get_permissions_batch", None)
    if not callable(batch):
        return None

    by_server: dict = {}
    for n in notifications:
        sid_raw = getattr(n, "server_id", None)
        cid_raw = getattr(n, "channel_id", None)
        if sid_raw is None or cid_raw is None:
            continue
        try:
            sid = parse_id(sid_raw, "server_id")
            cid = parse_id(cid_raw, "channel_id")
        except (HardeningViolation, TypeError, ValueError):
            continue
        by_server.setdefault(sid, set()).add(cid)
    if not by_server:
        return {}

    verdicts: dict = {}
    for sid, channel_ids in by_server.items():
        ordered = sorted(channel_ids)
        for start in range(0, len(ordered), _NOTIF_VIEW_BATCH_CHUNK):
            chunk = ordered[start : start + _NOTIF_VIEW_BATCH_CHUNK]
            try:
                resolved = batch(user_id, sid, chunk) or {}
            except Exception as exc:
                logger.debug(f"notification live-view batch failed: {exc}")
                return None
            if not isinstance(resolved, dict):
                # An unrecognised bulk result is unproven: keep the
                # original per-channel gate instead of guessing a verdict.
                return None
            for raw_cid, perms in resolved.items():
                if not isinstance(perms, dict):
                    continue
                try:
                    cid = parse_id(raw_cid, "channel_id")
                except (HardeningViolation, TypeError, ValueError):
                    continue
                # Only ever file a verdict for a channel this page asked
                # about on this server.
                if cid in channel_ids:
                    verdicts[(sid, cid)] = bool(perms.get("channels.view", False))
    return verdicts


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

    # One bounded batch per server resolves the whole page's distinct
    # channels; channels it did not prove keep the coalesced per-channel
    # check below. ``None`` (resolver missing/failed) is exactly the old path.
    batch_verdicts = _batch_notifications_channel_view_verdicts(
        servers, user_id, notifications
    )

    allowed = []
    for n in notifications:
        sid = getattr(n, "server_id", None)
        cid = getattr(n, "channel_id", None)
        if sid is None or cid is None:
            allowed.append(n)
            continue
        if batch_verdicts is not None:
            try:
                batch_key = (parse_id(sid, "server_id"), parse_id(cid, "channel_id"))
            except (HardeningViolation, TypeError, ValueError):
                batch_key = None
            if batch_key is not None and batch_key in batch_verdicts:
                if batch_verdicts[batch_key]:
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


@router.put(
    "/users/@me/notification-settings/channels/{channel_id}/mute",
    response_model=ChannelNotificationOverrideResponse,
    summary="Mute or unmute one channel for the caller",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid channel ID or duration"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        404: {"model": ErrorResponse, "description": "Channel not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def set_channel_mute(
    channel_id: str,
    body: ChannelMuteRequest,
    current_user: TokenInfo = Depends(get_current_user),
) -> ChannelNotificationOverrideResponse:
    """Set/clear the caller's per-channel notification mute override.

    Independent of any server-wide/global setting: this only writes the
    caller's ``notif_channel_overrides`` row for this one channel.
    Durations are a closed set (0 = until unmuted, 15/60/480/1440
    minutes); the schema enforces it for HTTP callers and it is
    re-checked here so direct handler calls cannot bypass it.
    """
    require_user_token(current_user)
    notif_mod = api.get_notifications()
    if not notif_mod:
        raise HTTPException(status_code=500, detail="Notification module not available")

    try:
        cid = _parse_channel_id(channel_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid channel ID")

    muted = bool(getattr(body, "muted", False))
    duration = getattr(body, "duration_minutes", None)
    if muted:
        if duration is None:
            duration = 0
        if duration not in ALLOWED_CHANNEL_MUTE_DURATIONS_MINUTES:
            raise HTTPException(
                status_code=400,
                detail="duration_minutes must be one of 0, 15, 60, 480, 1440",
            )
    elif duration not in (None, 0):
        raise HTTPException(
            status_code=400,
            detail="duration_minutes must be omitted when muted is false",
        )

    # Only channels the caller can read may be muted (404 otherwise).
    _resolve_readable_channel(current_user.user_id, cid)

    now_ms = _now_ms()
    try:
        if muted:
            muted_until = None if duration == 0 else now_ms + int(duration) * 60_000
            override = notif_mod.set_channel_override(
                current_user.user_id,
                cid,
                NotificationLevel.MUTED,
                muted_until,
            )
        else:
            notif_mod.delete_channel_override(current_user.user_id, cid)
            override = None
    except HTTPException:
        raise
    except Exception as e:
        logger.error(
            f"Failed to set channel mute {channel_id} for user {current_user.user_id}: {e}"
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )

    _invalidate_channel_lists()
    return _effective_mute_response(cid, override, now_ms=now_ms)


@router.get(
    "/users/@me/notification-settings/channels/{channel_id}/mute",
    response_model=ChannelNotificationOverrideResponse,
    summary="Get the caller's effective mute state for one channel",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid channel ID"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        404: {"model": ErrorResponse, "description": "Channel not found"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_channel_mute(
    channel_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> ChannelNotificationOverrideResponse:
    """Return the effective per-channel mute state + expiry for the caller."""
    require_user_token(current_user)
    notif_mod = api.get_notifications()
    if not notif_mod:
        raise HTTPException(status_code=500, detail="Notification module not available")

    try:
        cid = _parse_channel_id(channel_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid channel ID")

    _resolve_readable_channel(current_user.user_id, cid)

    try:
        override = notif_mod.get_channel_override(current_user.user_id, cid)
    except Exception as e:
        logger.error(
            f"Failed to get channel mute {channel_id} for user {current_user.user_id}: {e}"
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
    return _effective_mute_response(cid, override)
