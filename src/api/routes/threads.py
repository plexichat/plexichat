"""
Thread routes - Channel thread endpoints.

Exposes the previously headless threads core module over HTTP and emits
THREAD_CREATE / THREAD_UPDATE / THREAD_DELETE gateway events so connected
clients update their thread lists live without a refresh.
"""

from src.core.security.hardening import parse_id

from typing import List, Optional

from fastapi import APIRouter, HTTPException, Depends, Body, Query
from pydantic import BaseModel, Field

import src.api as api
import utils.logger as logger
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.routes.users.helpers import require_user_token
from src.core.telemetry.scrubbing import redact_secrets
from src.api.schemas.common import SnowflakeID, ErrorResponse, SuccessResponse
from src.api.schemas.threads import (
    ThreadCreateRequest,
    ThreadUpdateRequest,
    ThreadResponse,
)
from src.core.events.gateway_emit import (
    emit_thread_create,
    emit_thread_update,
    emit_thread_delete,
)
from src.core.events.snowflakes import stringify_snowflake_ids


class ThreadMessageRequest(BaseModel):
    content: str = Field(
        ..., min_length=1, max_length=2000, description="Message content"
    )


router = APIRouter()


def _thread_to_response(thread) -> ThreadResponse:
    """Serialize a Thread dataclass into a response model."""
    thread_type = getattr(thread.thread_type, "value", thread.thread_type)
    state = getattr(thread.state, "value", thread.state)
    duration = getattr(
        thread.auto_archive_duration, "value", thread.auto_archive_duration
    )
    return ThreadResponse(
        id=SnowflakeID(thread.id),
        channel_id=SnowflakeID(thread.channel_id),
        server_id=SnowflakeID(thread.server_id),
        owner_id=SnowflakeID(thread.owner_id),
        name=redact_secrets(thread.name),
        thread_type=thread_type,
        state=state,
        parent_message_id=(
            SnowflakeID(thread.parent_message_id)
            if thread.parent_message_id is not None
            else None
        ),
        auto_archive_duration=int(duration),
        message_count=thread.message_count,
        member_count=thread.member_count,
        created_at=thread.created_at,
        archived_at=getattr(thread, "archived_at", None),
        last_message_at=getattr(thread, "last_message_at", None),
        locked=getattr(thread, "locked", False),
    )


def _thread_to_dict(thread) -> dict:
    """Gateway-safe dict for THREAD_* dispatch payloads.

    Snowflake ids are decimal strings so a JSON number past 2**53 is never
    rounded by JS clients. Routing ids stay available as ints via the
    gateway emitters, which coerce back with ``int()``.
    """
    parent_message_id = getattr(thread, "parent_message_id", None)
    return {
        "id": str(thread.id),
        "channel_id": str(thread.channel_id),
        "parent_id": str(thread.channel_id),
        "guild_id": str(thread.server_id),
        "owner_id": str(thread.owner_id),
        "name": thread.name,
        "thread_type": getattr(thread.thread_type, "value", thread.thread_type),
        "state": getattr(thread.state, "value", thread.state),
        "parent_message_id": None
        if parent_message_id is None
        else str(parent_message_id),
        "message_count": thread.message_count,
        "member_count": thread.member_count,
        "created_at": thread.created_at,
        "last_message_at": getattr(thread, "last_message_at", None),
        "locked": getattr(thread, "locked", False),
    }


def _get_threads():
    threads_mod = api.get_threads()
    if not threads_mod:
        raise HTTPException(
            status_code=503,
            detail={"error": {"code": 503, "message": "Threads module not available"}},
        )
    return threads_mod


# M6: ciphertext blobs must never leave the API in default list/detail
# payloads. The manager storage layer legitimately keeps
# ``content_encrypted`` for decryption fallback, so stripping happens here
# at the route serialization layer.
_CIPHERTEXT_RESPONSE_FIELDS = frozenset({"content_encrypted"})


def _strip_message_ciphertext(msg):
    """Return a copy of a thread-message payload without ciphertext fields."""
    if isinstance(msg, dict):
        clean = dict(msg)
        for field in _CIPHERTEXT_RESPONSE_FIELDS:
            clean.pop(field, None)
        return clean
    if hasattr(msg, "model_copy"):
        try:
            return msg.model_copy(update={f: None for f in _CIPHERTEXT_RESPONSE_FIELDS})
        except Exception as copy_error:
            # Fall back to clearing the fields in place below.
            logger.debug(f"thread message model_copy failed: {copy_error}")
    for field in _CIPHERTEXT_RESPONSE_FIELDS:
        if hasattr(msg, field):
            try:
                setattr(msg, field, None)
            except Exception as clear_error:
                logger.debug(f"thread ciphertext field clear failed: {clear_error}")
    return msg


def _strip_messages_ciphertext(msgs):
    """Strip ciphertext fields from a list of thread-message payloads."""
    return [_strip_message_ciphertext(m) for m in (msgs or [])]


def _parse_type(threads_mod, value: str):
    try:
        return threads_mod.ThreadType(value)
    except (ValueError, KeyError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread type"}},
        )


#: Auto-archive is a fixed set of durations, not an arbitrary integer.
MAX_AUTO_ARCHIVE_MINUTES = 10080
ALLOWED_AUTO_ARCHIVE_MINUTES = frozenset({60, 1440, 4320, 10080})


def _parse_duration(threads_mod, value: int):
    try:
        minutes = int(value)
    except (TypeError, ValueError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid auto-archive duration"}},
        )
    if minutes < 60 or minutes > MAX_AUTO_ARCHIVE_MINUTES:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid auto-archive duration"}},
        )
    try:
        return threads_mod.AutoArchiveDuration(minutes)
    except (ValueError, KeyError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid auto-archive duration"}},
        )


def _map_thread_exception(e: Exception) -> Optional[HTTPException]:
    name = type(e).__name__
    if name == "ThreadNotFoundError":
        return HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Thread not found"}},
        )
    if name in ("ThreadAccessDeniedError", "PermissionDeniedError"):
        return HTTPException(
            status_code=403,
            detail={"error": {"code": 403, "message": "Access denied"}},
        )
    if name in ("ThreadNameError",):
        return HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread name"}},
        )
    if name in (
        "ThreadArchivedError",
        "ThreadLockedError",
        "ThreadError",
        "ThreadMemberExistsError",
    ):
        return HTTPException(
            status_code=409,
            detail={"error": {"code": 409, "message": "Thread is unavailable"}},
        )
    if name in ("ThreadMemberNotFoundError",):
        return HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Member not found"}},
        )
    if name in ("ChannelNotFoundError",):
        return HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Channel not found"}},
        )
    if name == "MessageNotFoundError":
        return HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Message not found"}},
        )
    if name == "RateLimitError":
        return HTTPException(
            status_code=429,
            detail={"error": {"code": 429, "message": "Rate limit exceeded"}},
        )
    return None


@router.get(
    "/channels/{channel_id}/threads",
    response_model=List[ThreadResponse],
    summary="List active threads in a channel",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid channel ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        503: {"model": ErrorResponse, "description": "Threads module not available"},
    },
    tags=["Threads"],
)
async def list_channel_threads(
    channel_id: str,
    # SECURITY: thread_threads is attacker-growable (one row per created
    # thread) and this route loaded/serialized every active thread in a
    # channel on each request. Bound both the page size and how deep a
    # caller may page. Internal no-limit callers are intact.
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
    current_user: TokenInfo = Depends(get_current_user),
) -> List[ThreadResponse]:
    threads_mod = _get_threads()
    try:
        cid = parse_id(channel_id, "channel_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid channel ID"}},
        )
    try:
        threads = threads_mod.get_active_threads(
            current_user.user_id, cid, limit=limit, offset=offset
        )
        return [_thread_to_response(t) for t in (threads or [])]
    except HTTPException:
        raise
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(
            f"Error listing threads in channel {channel_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/channels/{channel_id}/threads",
    response_model=ThreadResponse,
    summary="Create a thread in a channel",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Channel or message not found"},
        503: {"model": ErrorResponse, "description": "Threads module not available"},
    },
    tags=["Threads"],
)
async def create_channel_thread(
    channel_id: str,
    body: ThreadCreateRequest = Body(...),
    current_user: TokenInfo = Depends(get_current_user),
) -> ThreadResponse:
    # A bot token's user_id is its human owner (bot id lives in
    # account_id), so without this gate the caller would wield the
    # owner's channels.view/messages.send and threads.create_* authority
    # to create threads (as owner, and as the new thread's owner/member)
    # in channels. Mirror the join/leave/member/state-management/send
    # guards in this module before any backend lookup.
    require_user_token(current_user)
    threads_mod = _get_threads()
    try:
        cid = parse_id(channel_id, "channel_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid channel ID"}},
        )

    thread_type = _parse_type(threads_mod, body.thread_type)
    duration = _parse_duration(threads_mod, body.auto_archive_duration)

    try:
        if body.parent_message_id is not None:
            # ``SnowflakeID`` bounds the numeric value but its str validator
            # still uses ``int()``, which accepts underscores and Unicode
            # digits. A handler called directly (or a schema change) must not
            # let those spellings resolve to a different message id than the
            # caller wrote, so re-parse through the ASCII-only guard.
            try:
                parent_message_id = parse_id(
                    str(body.parent_message_id), "parent_message_id"
                )
            except (ValueError, TypeError):
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "Invalid parent message ID",
                        }
                    },
                )
            thread = threads_mod.create_thread_from_message(
                current_user.user_id,
                parent_message_id,
                body.name,
                thread_type,
                duration,
                expected_channel_id=cid,
            )
        else:
            thread = threads_mod.create_thread(
                current_user.user_id,
                cid,
                body.name,
                thread_type,
                duration,
            )
    except HTTPException:
        raise
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(
            f"Error creating thread in channel {channel_id}: {e}", exc_info=True
        )
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )

    emit_thread_create(_thread_to_dict(thread))
    return _thread_to_response(thread)


@router.get(
    "/threads/{thread_id}",
    response_model=ThreadResponse,
    summary="Get a thread",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid thread ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Thread not found"},
        503: {"model": ErrorResponse, "description": "Threads module not available"},
    },
    tags=["Threads"],
)
async def get_thread(
    thread_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> ThreadResponse:
    threads_mod = _get_threads()
    try:
        tid = parse_id(thread_id, "thread_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread ID"}},
        )
    try:
        thread = threads_mod.get_thread(current_user.user_id, tid)
    except HTTPException:
        raise
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Error fetching thread {thread_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
    if not thread:
        raise HTTPException(
            status_code=404,
            detail={"error": {"code": 404, "message": "Thread not found"}},
        )
    return _thread_to_response(thread)


@router.patch(
    "/threads/{thread_id}",
    response_model=ThreadResponse,
    summary="Update a thread",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid request"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Thread not found"},
        503: {"model": ErrorResponse, "description": "Threads module not available"},
    },
    tags=["Threads"],
)
async def update_thread(
    thread_id: str,
    body: ThreadUpdateRequest = Body(...),
    current_user: TokenInfo = Depends(get_current_user),
) -> ThreadResponse:
    # A bot token's user_id is its human owner (bot id lives in
    # account_id), so without this gate the caller would wield the
    # owner's threads.manage authority (can_manage_thread) to rename/reconfigure
    # this thread. Mirror the join/leave/member/send guards in this
    # module before any backend lookup.
    require_user_token(current_user)
    threads_mod = _get_threads()
    try:
        tid = parse_id(thread_id, "thread_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread ID"}},
        )

    duration = None
    if body.auto_archive_duration is not None:
        duration = _parse_duration(threads_mod, body.auto_archive_duration)

    try:
        thread = threads_mod.update_thread(
            current_user.user_id, tid, body.name, duration
        )
    except HTTPException:
        raise
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Error updating thread {thread_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )

    emit_thread_update(_thread_to_dict(thread))
    return _thread_to_response(thread)


@router.delete(
    "/threads/{thread_id}",
    response_model=SuccessResponse,
    summary="Delete a thread",
    responses={
        400: {"model": ErrorResponse, "description": "Invalid thread ID"},
        401: {"model": ErrorResponse, "description": "Not authenticated"},
        403: {"model": ErrorResponse, "description": "Access denied"},
        404: {"model": ErrorResponse, "description": "Thread not found"},
        503: {"model": ErrorResponse, "description": "Threads module not available"},
    },
    tags=["Threads"],
)
async def delete_thread(
    thread_id: str,
    current_user: TokenInfo = Depends(get_current_user),
) -> SuccessResponse:
    # A bot token's user_id is its human owner (bot id lives in
    # account_id), so without this gate the caller would wield the
    # owner's threads.manage authority (can_manage_thread) to delete
    # this thread. Mirror the join/leave/member/send guards in this
    # module before any backend lookup.
    require_user_token(current_user)
    threads_mod = _get_threads()
    try:
        tid = parse_id(thread_id, "thread_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread ID"}},
        )

    thread = None
    try:
        thread = threads_mod.get_thread(current_user.user_id, tid)
    except Exception:
        thread = None

    try:
        threads_mod.delete_thread(current_user.user_id, tid)
    except HTTPException:
        raise
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Error deleting thread {thread_id}: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )

    if thread is not None:
        emit_thread_delete(
            tid,
            guild_id=getattr(thread, "server_id", None),
            parent_id=getattr(thread, "channel_id", None),
        )
    else:
        emit_thread_delete(tid)
    return SuccessResponse(success=True, message=None)


@router.post(
    "/threads/{thread_id}/join",
    summary="Join a thread",
    tags=["Threads"],
)
async def join_thread(
    thread_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    # A bot token's user_id is its human owner (bot id lives in
    # account_id), so without this gate joining would add the owner --
    # not the bot -- as a thread member. Mirror the membership and
    # send guards in this module before any backend lookup.
    require_user_token(current_user)
    threads_mod = _get_threads()
    try:
        tid = parse_id(thread_id, "thread_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread ID"}},
        )
    try:
        member = threads_mod.join_thread(current_user.user_id, tid)
        return {
            "success": True,
            "member": {
                "thread_id": str(member.thread_id),
                "user_id": str(member.user_id),
            },
        }
    except Exception as e:
        if type(e).__name__ == "ThreadMemberExistsError":
            return {
                "success": True,
                "member": {"thread_id": str(tid), "user_id": str(current_user.user_id)},
            }
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Threads route error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/threads/{thread_id}/leave",
    summary="Leave a thread",
    tags=["Threads"],
)
async def leave_thread(
    thread_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    # A bot token's user_id is its human owner (bot id lives in
    # account_id), so without this gate leaving would delete the
    # owner's thread membership. Mirror the leave-server guard and
    # the membership/send guards in this module before any lookup.
    require_user_token(current_user)
    threads_mod = _get_threads()
    try:
        tid = parse_id(thread_id, "thread_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread ID"}},
        )
    try:
        threads_mod.leave_thread(current_user.user_id, tid)
        return {"success": True}
    except Exception as e:
        if type(e).__name__ == "ThreadMemberNotFoundError":
            return {"success": True}
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Threads route error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/threads/{thread_id}/members",
    summary="List thread members",
    tags=["Threads"],
)
async def list_thread_members(
    thread_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    threads_mod = _get_threads()
    try:
        tid = parse_id(thread_id, "thread_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread ID"}},
        )
    try:
        members = threads_mod.get_thread_members(current_user.user_id, tid)
        return [
            {
                "thread_id": str(m.thread_id),
                "user_id": str(m.user_id),
                "joined_at": m.joined_at,
            }
            for m in (members or [])
        ]
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Threads route error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/threads/{thread_id}/members/{user_id}",
    summary="Add member to thread",
    tags=["Threads"],
)
async def add_thread_member(
    thread_id: str,
    user_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    # A bot token's user_id is its human owner (bot id lives in
    # account_id), so without this gate the caller would wield the
    # owner's thread membership / threads.manage authority to add
    # members. Mirror the join/leave and send guards in this module
    # before any backend lookup.
    require_user_token(current_user)
    threads_mod = _get_threads()
    try:
        tid = parse_id(thread_id, "thread_id")
        uid = parse_id(user_id, "user_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400, detail={"error": {"code": 400, "message": "Invalid ID"}}
        )
    try:
        member = threads_mod.add_member(current_user.user_id, tid, uid)
        return {
            "success": True,
            "member": {
                "thread_id": str(member.thread_id),
                "user_id": str(member.user_id),
            },
        }
    except Exception as e:
        if type(e).__name__ == "ThreadMemberExistsError":
            return {
                "success": True,
                "member": {"thread_id": str(tid), "user_id": str(uid)},
            }
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Threads route error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.delete(
    "/threads/{thread_id}/members/{user_id}",
    summary="Remove member from thread",
    tags=["Threads"],
)
async def remove_thread_member(
    thread_id: str,
    user_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    # A bot token's user_id is its human owner (bot id lives in
    # account_id), so without this gate the caller would wield the
    # owner's thread membership / threads.manage authority to remove
    # members. Mirror the join/leave and send guards in this module
    # before any backend lookup.
    require_user_token(current_user)
    threads_mod = _get_threads()
    try:
        tid = parse_id(thread_id, "thread_id")
        uid = parse_id(user_id, "user_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400, detail={"error": {"code": 400, "message": "Invalid ID"}}
        )
    try:
        threads_mod.remove_member(current_user.user_id, tid, uid)
        return {"success": True}
    except Exception as e:
        if type(e).__name__ == "ThreadMemberNotFoundError":
            return {"success": True}
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Threads route error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/threads/{thread_id}/archive",
    summary="Archive thread",
    tags=["Threads"],
)
async def archive_thread_ep(
    thread_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    # A bot token's user_id is its human owner (bot id lives in
    # account_id), so without this gate the caller would wield the
    # owner's threads.manage authority (can_manage_thread) to archive
    # this thread. Mirror the join/leave/member/send guards in this
    # module before any backend lookup.
    require_user_token(current_user)
    threads_mod = _get_threads()
    try:
        tid = parse_id(thread_id, "thread_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread ID"}},
        )
    try:
        thread = threads_mod.archive_thread(current_user.user_id, tid)
        emit_thread_update(_thread_to_dict(thread))
        return _thread_to_response(thread)
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Threads route error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/threads/{thread_id}/unarchive",
    summary="Unarchive thread",
    tags=["Threads"],
)
async def unarchive_thread_ep(
    thread_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    # A bot token's user_id is its human owner (bot id lives in
    # account_id), so without this gate the caller would wield the
    # owner's threads.manage authority (can_manage_thread) to unarchive
    # this thread. Mirror the join/leave/member/send guards in this
    # module before any backend lookup.
    require_user_token(current_user)
    threads_mod = _get_threads()
    try:
        tid = parse_id(thread_id, "thread_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread ID"}},
        )
    try:
        thread = threads_mod.unarchive_thread(current_user.user_id, tid)
        emit_thread_update(_thread_to_dict(thread))
        return _thread_to_response(thread)
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Threads route error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/threads/{thread_id}/lock",
    summary="Lock thread",
    tags=["Threads"],
)
async def lock_thread_ep(
    thread_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    # A bot token's user_id is its human owner (bot id lives in
    # account_id), so without this gate the caller would wield the
    # owner's threads.manage authority (can_manage_thread) to lock
    # this thread. Mirror the join/leave/member/send guards in this
    # module before any backend lookup.
    require_user_token(current_user)
    threads_mod = _get_threads()
    try:
        tid = parse_id(thread_id, "thread_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread ID"}},
        )
    try:
        thread = threads_mod.lock_thread(current_user.user_id, tid)
        emit_thread_update(_thread_to_dict(thread))
        return _thread_to_response(thread)
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Threads route error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/threads/{thread_id}/unlock",
    summary="Unlock thread",
    tags=["Threads"],
)
async def unlock_thread_ep(
    thread_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    # A bot token's user_id is its human owner (bot id lives in
    # account_id), so without this gate the caller would wield the
    # owner's threads.manage authority (can_manage_thread) to unlock
    # this thread. Mirror the join/leave/member/send guards in this
    # module before any backend lookup.
    require_user_token(current_user)
    threads_mod = _get_threads()
    try:
        tid = parse_id(thread_id, "thread_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread ID"}},
        )
    try:
        thread = threads_mod.unlock_thread(current_user.user_id, tid)
        emit_thread_update(_thread_to_dict(thread))
        return _thread_to_response(thread)
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Threads route error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/channels/{channel_id}/threads/archived",
    summary="List archived threads",
    tags=["Threads"],
)
async def list_archived_threads(
    channel_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    threads_mod = _get_threads()
    try:
        cid = parse_id(channel_id, "channel_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid channel ID"}},
        )
    try:
        threads = threads_mod.get_archived_threads(current_user.user_id, cid)
        return [_thread_to_response(t) for t in (threads or [])]
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Threads route error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/users/@me/threads",
    summary="List my threads",
    tags=["Threads"],
)
async def list_my_threads(
    current_user: TokenInfo = Depends(get_current_user),
    # SECURITY: thread_threads is attacker-growable (one row per created
    # thread) and this /@me route loaded/serialized every thread the caller
    # had joined on each request. Bound both the page size and how deep a
    # caller may page. Internal no-limit callers are intact.
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0, le=1_000_000),
):
    # A bot token user_id is its human owner (bot id lives in account_id).
    # This /@me handler returns threads for current_user.user_id, so without
    # the gate a bot credential would read its owner private thread list.
    require_user_token(current_user)

    threads_mod = _get_threads()
    try:
        threads = threads_mod.get_user_threads(
            current_user.user_id, limit=limit, offset=offset
        )
        return [_thread_to_response(t) for t in (threads or [])]
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Threads route error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/threads/{thread_id}/messages",
    summary="Get thread messages",
    tags=["Threads"],
)
async def get_thread_messages(
    thread_id: str,
    limit: int = Query(50, ge=1, le=100),
    before_id: Optional[str] = Query(None, max_length=32),
    after_id: Optional[str] = Query(None, max_length=32),
    current_user: TokenInfo = Depends(get_current_user),
):
    threads_mod = _get_threads()
    # Parse the thread id and both pagination cursors through the shared
    # snowflake guard. A bare ``int()`` accepted negatives, zero, identifiers
    # past 2**63-1 and Unicode/underscore digits, and a non-numeric cursor
    # raised out of the manager call as a 500 instead of the documented 400.
    # All three reach SQL lookups, so validate them at the route boundary.
    try:
        tid = parse_id(thread_id, "thread_id")
        before = parse_id(before_id, "before_id") if before_id else None
        after = parse_id(after_id, "after_id") if after_id else None
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread or cursor ID"}},
        )
    try:
        msgs = threads_mod.get_messages(
            current_user.user_id, tid, limit=limit, before_id=before, after_id=after
        )
        return stringify_snowflake_ids(_strip_messages_ciphertext(msgs or []))
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Threads route error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/threads/{thread_id}/messages",
    summary="Send message to thread",
    tags=["Threads"],
)
async def send_thread_message(
    thread_id: str,
    body: ThreadMessageRequest = Body(...),
    current_user: TokenInfo = Depends(get_current_user),
):
    # A bot token's user_id is its human owner (bot id lives in
    # account_id). Thread replies are authored as that id, so a delegated
    # credential would post as the owner. Reject it before any backend
    # access, mirroring the owner-scoped message send/edit/delete routes.
    require_user_token(current_user)
    threads_mod = _get_threads()
    try:
        tid = parse_id(thread_id, "thread_id")
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid thread ID"}},
        )
    content = body.content
    if not content or not str(content).strip():
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Content required"}},
        )
    try:
        msg = threads_mod.send_message(current_user.user_id, tid, str(content))
        return stringify_snowflake_ids(_strip_message_ciphertext(msg))
    except Exception as e:
        mapped = _map_thread_exception(e)
        if mapped:
            raise mapped
        logger.error(f"Threads route error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
