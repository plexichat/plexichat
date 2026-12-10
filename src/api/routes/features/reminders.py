from fastapi import APIRouter, Depends, Query, HTTPException
from pydantic import BaseModel, Field, field_validator, model_validator
from typing import Literal, Optional

import src.api as api
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.common import ErrorResponse, SnowflakeID
from src.core.events.snowflakes import stringify_snowflake_ids
from src.core.messaging.services.reminders import (
    ReminderService,
    InvalidDueError,
    ReminderLimitError,
)
from src.core.telemetry.scrubbing import redact_secrets
from src.api.routes.users.helpers import require_user_token
from .common import parse_id, raise_internal
import utils.logger as logger

router = APIRouter()

ReminderPreset = Literal["one_hour", "tomorrow", "next_week"]


class ReminderCreateRequest(BaseModel):
    message_id: SnowflakeID = Field(
        ..., description="ID of the message to be reminded about"
    )
    preset: Optional[ReminderPreset] = Field(
        None, description="Due preset: one_hour, tomorrow, or next_week"
    )
    due_at: Optional[str] = Field(
        None,
        max_length=64,
        description="Explicit due instant as an ISO-8601 timestamp",
    )

    @field_validator("due_at")
    @classmethod
    def _nonblank_due_at(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        candidate = value.strip()
        return candidate or None

    @model_validator(mode="after")
    def _preset_or_due_at_required(self):
        if self.preset is None and self.due_at is None:
            raise ValueError("preset or due_at is required")
        return self


def _error(status_code: int, message: str) -> HTTPException:
    return HTTPException(
        status_code=status_code,
        detail={"error": {"code": status_code, "message": message}},
    )


@router.post(
    "/reminders",
    summary="Remind me about a message",
    responses={
        400: {"model": ErrorResponse},
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
        422: {"model": ErrorResponse},
    },
)
async def create_reminder(
    body: ReminderCreateRequest, current_user: TokenInfo = Depends(get_current_user)
):
    require_user_token(current_user)
    message_id = parse_id(body.message_id, "message ID")
    messaging = api.get_messaging()
    if not messaging:
        raise_internal("Internal server error")

    service = ReminderService(api.get_db(), messaging)
    try:
        result = service.create_reminder(
            user_id=current_user.user_id,
            message_id=message_id,
            preset=body.preset,
            due_at=body.due_at,
        )
    except InvalidDueError:
        # The due instant is caller-supplied data, validated before any
        # message lookup, so this response cannot leak message existence.
        raise _error(422, "Invalid due time")
    except ReminderLimitError:
        raise _error(400, "Reminder limit reached")
    except (ValueError, PermissionError):
        # Same existence-oracle contract as bookmarks: nonexistent messages
        # and messages the caller cannot read are indistinguishable.
        logger.debug("Reminder create denied for user %s", current_user.user_id)
        raise _error(404, "Message not found")
    except Exception:
        logger.error(
            "Reminder create failed for user %s", current_user.user_id, exc_info=True
        )
        raise_internal("Internal server error")
    return {"success": True, "reminder": stringify_snowflake_ids(result or {})}


@router.get(
    "/reminders",
    summary="List your message reminders",
    responses={401: {"model": ErrorResponse}},
)
async def list_reminders(
    limit: int = Query(50, ge=1, le=100),
    current_user: TokenInfo = Depends(get_current_user),
):
    require_user_token(current_user)
    if not api.get_messaging():
        raise_internal("Internal server error")
    service = ReminderService(api.get_db(), api.get_messaging())
    try:
        results = service.list_reminders(current_user.user_id, limit)
    except Exception:
        logger.error(
            "Reminder list failed for user %s", current_user.user_id, exc_info=True
        )
        raise_internal("Internal server error")
    # Read-time scrub, mirroring the scheduled-message list: a preview must
    # never hand a pasted credential back to its owner in plaintext.
    for row in results or []:
        if isinstance(row, dict) and row.get("content_preview"):
            row["content_preview"] = redact_secrets(row["content_preview"])
    return {"reminders": stringify_snowflake_ids(results or [])}


@router.delete(
    "/reminders/{reminder_id}",
    summary="Dismiss a reminder",
    responses={
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
    },
)
async def dismiss_reminder(
    reminder_id: str, current_user: TokenInfo = Depends(get_current_user)
):
    require_user_token(current_user)
    rid = parse_id(reminder_id, "reminder ID")
    service = ReminderService(api.get_db(), api.get_messaging())
    # Scoped to the caller: another user's reminder and a nonexistent id
    # produce the identical 404.
    if not service.dismiss_reminder(current_user.user_id, rid):
        raise _error(404, "Reminder not found")
    return {"success": True}
