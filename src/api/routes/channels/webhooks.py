from html import escape as html_escape
from typing import Any, List, Optional

from fastapi import HTTPException, Depends, Query
from starlette.concurrency import run_in_threadpool

import src.api as api
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.servers import WebhookResponse
from src.api.schemas.common import ErrorResponse, SnowflakeID
from src.core.security.errors import TextRejected
from src.core.security.policies import RejectUICharacters

import utils.logger as logger

from .base import ChannelBase
from .helpers import (
    require_channel_snowflake,
    require_pagination,
    require_order,
    require_sort,
    WEBHOOK_SORT_FIELDS,
    sanitize_webhook_fields,
)
from ..exception_mapping import raise_mapped

# A bot token's ``user_id`` is its human owner; this route authorizes via
# that owner's channel/server access, so reject bot credentials as the
# webhook management router already does.
from ..users.helpers import require_user_token


# Stored rows can predate the write-time UIText policy or arrive from an
# import/tool path that bypassed the request schema. The listing boundary
# therefore re-checks the name it reflects, using the same policy the request
# models and channel text fields use.
_WEBHOOK_NAME_POLICY = RejectUICharacters()


def _safe_webhook_name(name: Any) -> str:
    """Return a stored webhook name that is safe to echo into a client UI.

    Names that pass the shared UI-text policy are unchanged. A rejected value
    is HTML-escaped instead of being reflected verbatim, so markup from a
    legacy/imported row cannot become stored XSS in an admin view or steer an
    outbound payload that embeds the name.
    """
    text = "" if name is None else str(name)
    try:
        return _WEBHOOK_NAME_POLICY.check(text, "webhook name")
    except TextRejected:
        return html_escape(text, quote=True)


def _webhook_to_response(w) -> WebhookResponse:
    """Build a webhook response with bounded, scheme-checked fields."""
    name, avatar_url = sanitize_webhook_fields(w.name, w.avatar_url)
    name = _safe_webhook_name(name)
    return WebhookResponse(
        id=SnowflakeID(w.id),
        channel_id=SnowflakeID(w.channel_id),
        server_id=SnowflakeID(w.server_id),
        creator_id=SnowflakeID(getattr(w, "creator_id", 0))
        if getattr(w, "creator_id", 0)
        else None,
        name=name,
        avatar_url=avatar_url,
        created_at=w.created_at,
    )


class ChannelWebhooksMixin(ChannelBase):
    def _register_routes(self) -> None:
        self.router.add_api_route(
            "/{channel_id}/webhooks",
            self._get_channel_webhooks,
            methods=["GET"],
            response_model=List[WebhookResponse],
            summary="Get channel webhooks",
            responses={
                400: {"model": ErrorResponse, "description": "Invalid channel ID"},
                401: {"model": ErrorResponse, "description": "Not authenticated"},
                403: {"model": ErrorResponse, "description": "Access denied"},
                404: {"model": ErrorResponse, "description": "Channel not found"},
                500: {"model": ErrorResponse, "description": "Internal server error"},
            },
        )

    async def _get_channel_webhooks(
        self,
        channel_id: str,
        limit: Optional[int] = Query(None, ge=1, le=200),
        offset: Optional[int] = Query(None, ge=0, le=100_000),
        sort: Optional[str] = Query(None, max_length=32),
        order: Optional[str] = Query(None, max_length=16),
        current_user: TokenInfo = Depends(get_current_user),
    ) -> List[WebhookResponse]:
        require_user_token(current_user)
        webhooks_mod = api.get_webhooks()
        if not webhooks_mod:
            logger.error("Webhooks module not available")
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {"code": 500, "message": "Webhooks module not available"}
                },
            )

        try:
            try:
                cid = require_channel_snowflake(channel_id)
            except HTTPException:
                logger.warning(f"Invalid channel ID format: {channel_id}")
                raise

            safe_limit, safe_offset = require_pagination(limit, offset)
            safe_sort = require_sort(sort, WEBHOOK_SORT_FIELDS)
            safe_order = require_order(order)

            # F8 FIX: existence/access pre-check consistent with channel CRUD
            # so correctness does not depend on the webhooks module raising
            # correctly-named exceptions (dual probe: 404 nonexistent vs 403
            # exists-but-blocked).
            servers_mod = api.get_servers()
            messaging_mod = api.get_messaging()

            has_access = False
            if servers_mod:
                try:
                    if servers_mod.get_channel(cid, current_user.user_id):
                        has_access = True
                except Exception as channel_error:
                    logger.debug(
                        f"webhook channel access check failed: {channel_error}"
                    )
            if not has_access and messaging_mod:
                try:
                    if messaging_mod.get_conversation(cid, current_user.user_id):
                        has_access = True
                except Exception as conv_error:
                    logger.debug(
                        f"webhook conversation access check failed: {conv_error}"
                    )

            if not has_access:
                exists = False
                if servers_mod:
                    try:
                        exists = bool(servers_mod.channel_exists(cid))
                    except Exception:
                        exists = False
                if not exists and messaging_mod:
                    try:
                        exists = bool(messaging_mod.conversation_exists(cid))
                    except Exception:
                        exists = False
                if not exists:
                    raise HTTPException(
                        status_code=404,
                        detail={
                            "error": {
                                "code": 404,
                                "message": "Channel not found",
                            }
                        },
                    )
                raise HTTPException(
                    status_code=403,
                    detail={"error": {"code": 403, "message": "Channel access denied"}},
                )

            try:
                webhooks = await run_in_threadpool(
                    webhooks_mod.get_channel_webhooks, current_user.user_id, cid
                )
                webhook_items = list(webhooks or [])
                if safe_sort:
                    webhook_items.sort(
                        key=lambda w: str(getattr(w, safe_sort, "")),
                        reverse=(safe_order == "desc"),
                    )
                return [
                    _webhook_to_response(w)
                    for w in webhook_items[safe_offset : safe_offset + safe_limit]
                ]
            except Exception as e:
                raise_mapped(
                    e,
                    not_found_message="Channel not found",
                    permission_message="Access denied",
                    invalid_message="Invalid request",
                )
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Unexpected error in get_channel_webhooks for {channel_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {
                        "code": 500,
                        "message": "Internal server error",
                    }
                },
            )
