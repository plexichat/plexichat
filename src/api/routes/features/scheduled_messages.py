from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field, field_validator
from typing import Optional

import src.api as api
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.common import ErrorResponse
from src.core.events.snowflakes import stringify_snowflake_ids
from src.core.messaging.services.scheduled import ScheduledMessageService
from src.core.security.hardening import reject_control_characters
from src.api.routes.users.helpers import require_user_token

# Non-admin list reads echo stored scheduled-message content verbatim; scrub
# pasted credentials on read so a legacy row cannot leak back to the author.
from src.core.telemetry.scrubbing import redact_secrets
from src.core.database.cache.request_local import coalesced_cache_get
from .common import parse_id, call_or_raise, resolve_participant_service

router = APIRouter()

MAX_CONTENT_LENGTH = 4000
MAX_SCHEDULED_AT_MS = 4102444800000  # 2100-01-01 in milliseconds
VALID_SCHEDULE_STATUSES = frozenset(
    {"pending", "scheduled", "sent", "cancelled", "failed"}
)

#: Request-local key prefixes for the read-time live-view gate. The backing
#: channel lookup is keyed by the normalized conversation id; the verdict key
#: carries the full check identity (viewer, server, channel, permission), so
#: rows from one channel share one verdict while different viewers or channels
#: never do. Both memos live only in the ASGI request cache and are bounded by
#: the page size, so a revocation is still observed on the next request.
_SCHED_CONV_CHANNEL_KEY = "sched-live-conv-channel:"
_SCHED_LIVE_VIEW_KEY = "sched-live-channel-view:"


def _resolve_page_channels(servers, rows):
    """Resolve every row's backing channel in one bulk query when supported.

    ``get_channel_by_conversation`` answers one conversation per call, so a
    page of N distinct conversations paid N point reads just to learn which
    rows are channel-backed (and most scheduled rows target DMs/groups, whose
    answer is "no channel"). The servers module already exposes the bulk
    reverse resolver used by other page reads
    (``get_channels_by_conversations``): one ``IN`` query answers the whole
    page with the same per-id result as the single lookup.

    Returns ``None`` when the bulk resolver is unavailable or fails, so the
    caller keeps the per-row (coalesced) path and its fail-closed behaviour
    unchanged.
    """
    bulk = getattr(servers, "get_channels_by_conversations", None)
    if not callable(bulk):
        return None
    conversation_ids = []
    seen = set()
    for row in rows:
        conv_id = row.get("conversation_id") if isinstance(row, dict) else None
        if conv_id is None:
            continue
        try:
            cid = int(conv_id)
        except Exception:
            continue
        if cid in seen:
            continue
        seen.add(cid)
        conversation_ids.append(cid)
    if not conversation_ids:
        return {}
    try:
        resolved = bulk(conversation_ids)
    except Exception:
        return None
    return resolved if isinstance(resolved, dict) else None


def _filter_scheduled_by_live_view(rows, user_id):
    """Drop channel-backed rows the caller can no longer view (fail closed).

    The list is authorized by the caller's user token and its query is
    owner-scoped, but each row carries plaintext ``content`` and attachment
    metadata for a target conversation. The create-time
    ``_assert_channel_post_access`` check is a snapshot: a user can lose
    ``channels.view`` on the backing server channel after scheduling (kick,
    role revoke, channel override). This read-time serialization must
    re-authorize every channel-backed row LIVE and fail closed when no
    permission authority is available. Genuine DM/group rows have no backing
    channel and stay author-scoped at creation.
    """
    if not rows:
        return []
    servers = api.get_servers()
    lookup = getattr(servers, "get_channel_by_conversation", None)
    has_permission = getattr(servers, "has_permission", None)
    if not (callable(lookup) and callable(has_permission)):
        # Without both resolvers no channel-backed row can be proven viewable.
        return []
    # One bulk reverse lookup for the page when the servers module supports
    # it; None keeps the per-row path below (old managers, or a failed bulk
    # read). A requested id missing from a partial answer also falls back, so
    # a broken resolver can never turn a channel row into a "DM" allow.
    channel_map = _resolve_page_channels(servers, rows)
    allowed = []
    for row in rows:
        conv_id = row.get("conversation_id") if isinstance(row, dict) else None
        if conv_id is None:
            continue
        try:
            cid = int(conv_id)
        except Exception:
            continue
        if channel_map is not None and cid in channel_map:
            info = channel_map[cid]
        else:
            # The backing-channel lookup has one answer per conversation for
            # the whole request. Coalesce it in the request-local store; a
            # failed lookup is not memoized, so the row still fails closed.
            try:
                info = coalesced_cache_get(
                    f"{_SCHED_CONV_CHANNEL_KEY}{cid}",
                    loader=lambda: lookup(cid),
                )
            except Exception:
                continue  # unresolvable backing channel: fail closed
        if not isinstance(info, dict):
            # No backing server channel: genuine DM/group conversation.
            allowed.append(row)
            continue
        channel_id = info.get("id")
        server_id = info.get("server_id")
        if channel_id is None or server_id is None:
            allowed.append(row)
            continue
        # Viewer, server, channel and permission are fixed for every row from
        # the same channel and cannot change mid-request. Coalesce identical
        # checks so a page of N rows from one channel pays one live verdict;
        # the key carries the full check identity, so no row can borrow
        # another viewer's/channel's answer.
        try:
            granted = bool(
                coalesced_cache_get(
                    f"{_SCHED_LIVE_VIEW_KEY}{user_id}:{server_id}:{channel_id}",
                    loader=lambda: bool(
                        has_permission(user_id, server_id, "channels.view", channel_id)
                    ),
                )
            )
        except Exception:
            granted = False
        if granted:
            allowed.append(row)
    return allowed


class ScheduledMessageRequest(BaseModel):
    conversation_id: str = Field(..., description="Target conversation ID")
    content: str = Field(
        ...,
        min_length=1,
        max_length=MAX_CONTENT_LENGTH,
        description="Message content",
    )
    scheduled_at: int = Field(
        ...,
        ge=1,
        le=MAX_SCHEDULED_AT_MS,
        description="Timestamp (ms) when to send",
    )

    @field_validator("content")
    @classmethod
    def _safe_content(cls, value: str, info):
        if not value or not value.strip():
            raise ValueError("content must not be blank")
        # Newlines and tabs are legitimate in a scheduled message; NUL, DEL
        # and the remaining C0 controls are never valid in stored text.
        if any(ord(ch) < 32 and ch not in "\t\n\r" for ch in value) or "\x7f" in value:
            raise ValueError("content contains control characters")
        reject_control_characters(
            value.replace("\t", "").replace("\n", "").replace("\r", ""), info.field_name
        )
        return value


@router.post(
    "/scheduled-messages",
    summary="Schedule a message",
    responses={400: {"model": ErrorResponse}, 401: {"model": ErrorResponse}},
)
async def create_scheduled_message(
    body: ScheduledMessageRequest, current_user: TokenInfo = Depends(get_current_user)
):
    require_user_token(current_user)
    conversation_id = parse_id(body.conversation_id, "conversation ID")

    db = api.get_db()
    messaging = api.get_messaging()
    participant_svc = resolve_participant_service(messaging)

    svc = ScheduledMessageService(db, participant_svc)

    result = call_or_raise(
        svc.create_scheduled_message,
        user_id=current_user.user_id,
        conversation_id=conversation_id,
        content=body.content,
        scheduled_at=body.scheduled_at,
    )
    return {"success": True, "scheduled_message": stringify_snowflake_ids(result)}


@router.get(
    "/scheduled-messages",
    summary="List your scheduled messages",
    responses={401: {"model": ErrorResponse}},
)
async def list_scheduled_messages(
    conversation_id: Optional[str] = None,
    status: Optional[str] = Query(None, max_length=32),
    limit: int = Query(50, ge=1, le=100),
    current_user: TokenInfo = Depends(get_current_user),
):
    require_user_token(current_user)
    if status is not None and status not in VALID_SCHEDULE_STATUSES:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid schedule status"}},
        )
    db = api.get_db()

    svc = ScheduledMessageService(db)
    conv_id = parse_id(conversation_id, "conversation ID") if conversation_id else None
    results = svc.list_scheduled_messages(current_user.user_id, conv_id, status, limit)
    # Read-time, per-item fail-closed view gate: the list query is
    # author-scoped, but each row must still earn its place in this
    # cross-conversation response against a LIVE channels.view grant.
    results = _filter_scheduled_by_live_view(results or [], current_user.user_id)
    # Read-time scrub: ``content`` is free text written without scrubbing, so
    # a credential pasted into an older row must not reach the author through
    # this non-admin list endpoint.
    for row in results or []:
        if isinstance(row, dict) and "content" in row:
            row["content"] = redact_secrets(row["content"])
    return {"scheduled_messages": stringify_snowflake_ids(results or [])}


@router.delete(
    "/scheduled-messages/{scheduled_id}",
    summary="Cancel a scheduled message",
    responses={400: {"model": ErrorResponse}, 401: {"model": ErrorResponse}},
)
async def cancel_scheduled_message(
    scheduled_id: str, current_user: TokenInfo = Depends(get_current_user)
):
    require_user_token(current_user)
    sid = parse_id(scheduled_id, "scheduled message ID")

    db = api.get_db()

    svc = ScheduledMessageService(db)

    call_or_raise(svc.cancel_scheduled_message, sid, current_user.user_id)
    return {"success": True}
