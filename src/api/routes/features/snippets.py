"""Per-user saved message snippets ("quick replies") routes.

Every endpoint is scoped to the authenticated human account: listing never
returns another user's snippets, and updating/deleting a snippet id owned by
somebody else answers the same 404 as a missing one.
"""

from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, field_validator

import src.api as api
from src.core.security.hardening import HardeningViolation, reject_control_characters
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.common import ErrorResponse
from src.api.routes.users.helpers import require_user_token
from src.core.chat_tracking.snippets import (
    SnippetLimitError,
    SnippetNotFoundError,
    SnippetService,
)
from src.core.events.snowflakes import stringify_snowflake_ids
from .common import parse_id, raise_bad_request, raise_internal, raise_not_found
import utils.logger as logger

router = APIRouter()


class SnippetCreateRequest(BaseModel):
    name: str = Field(
        ...,
        min_length=1,
        max_length=SnippetService.MAX_NAME_LENGTH,
        description="Short display name for the snippet",
    )

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        # Control-character gate only: a snippet name is free text and
        # legitimately contains apostrophes, which the ui_text policy rejects.
        try:
            return reject_control_characters(value, "name")
        except HardeningViolation as exc:
            raise ValueError(str(exc)) from exc

    content: str = Field(
        ...,
        min_length=1,
        max_length=SnippetService.MAX_CONTENT_LENGTH,
        description="Text inserted into the composer",
    )


class SnippetUpdateRequest(BaseModel):
    name: Optional[str] = Field(
        None,
        min_length=1,
        max_length=SnippetService.MAX_NAME_LENGTH,
        description="New display name",
    )

    @field_validator("name")
    @classmethod
    def _name(cls, value: Optional[str]) -> Optional[str]:
        # Same control-character gate as creation; None means "leave as is".
        if value is None:
            return value
        try:
            return reject_control_characters(value, "name")
        except HardeningViolation as exc:
            raise ValueError(str(exc)) from exc

    content: Optional[str] = Field(
        None,
        min_length=1,
        max_length=SnippetService.MAX_CONTENT_LENGTH,
        description="New snippet text",
    )


def _service() -> SnippetService:
    db = api.get_db()
    if not db:
        raise_internal("Internal server error")
    return SnippetService(db)


@router.post(
    "/snippets",
    summary="Save a snippet",
    responses={
        400: {"model": ErrorResponse},
        401: {"model": ErrorResponse},
    },
)
async def create_snippet(
    body: SnippetCreateRequest,
    current_user: TokenInfo = Depends(get_current_user),
):
    require_user_token(current_user)
    try:
        snippet = _service().create(current_user.user_id, body.name, body.content)
    except SnippetLimitError:
        raise_bad_request("Snippet limit reached")
    except ValueError as exc:
        raise_bad_request(str(exc))
    except Exception:
        logger.error(
            "Snippet create failed for user %s",
            current_user.user_id,
            exc_info=True,
        )
        raise_internal("Internal server error")
    return {"success": True, "snippet": stringify_snowflake_ids(snippet)}


@router.get(
    "/snippets",
    summary="List your saved snippets",
    responses={401: {"model": ErrorResponse}},
)
async def list_snippets(current_user: TokenInfo = Depends(get_current_user)):
    require_user_token(current_user)
    try:
        snippets = _service().list(current_user.user_id)
    except Exception:
        logger.error(
            "Snippet list failed for user %s",
            current_user.user_id,
            exc_info=True,
        )
        raise_internal("Internal server error")
    return {
        "snippets": stringify_snowflake_ids(snippets),
        "max": SnippetService.MAX_SNIPPETS_PER_USER,
    }


@router.patch(
    "/snippets/{snippet_id}",
    summary="Update one of your snippets",
    responses={
        400: {"model": ErrorResponse},
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
    },
)
async def update_snippet(
    snippet_id: str,
    body: SnippetUpdateRequest,
    current_user: TokenInfo = Depends(get_current_user),
):
    require_user_token(current_user)
    sid = parse_id(snippet_id, "snippet ID")
    try:
        snippet = _service().update(
            current_user.user_id, sid, name=body.name, content=body.content
        )
    except SnippetNotFoundError:
        raise_not_found("Snippet not found")
    except ValueError as exc:
        raise_bad_request(str(exc))
    except Exception:
        logger.error(
            "Snippet update failed for user %s",
            current_user.user_id,
            exc_info=True,
        )
        raise_internal("Internal server error")
    return {"success": True, "snippet": stringify_snowflake_ids(snippet)}


@router.delete(
    "/snippets/{snippet_id}",
    summary="Delete one of your snippets",
    responses={
        401: {"model": ErrorResponse},
        404: {"model": ErrorResponse},
    },
)
async def delete_snippet(
    snippet_id: str,
    current_user: TokenInfo = Depends(get_current_user),
):
    require_user_token(current_user)
    sid = parse_id(snippet_id, "snippet ID")
    try:
        removed = _service().delete(current_user.user_id, sid)
    except Exception:
        logger.error(
            "Snippet delete failed for user %s",
            current_user.user_id,
            exc_info=True,
        )
        raise_internal("Internal server error")
    if not removed:
        raise_not_found("Snippet not found")
    return {"success": True}
