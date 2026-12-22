"""
Channel mixin - DM channel and notes route handlers.
"""

from typing import List

from typing import Optional

from fastapi import HTTPException, Depends, Request

import src.api as api
import utils.logger as logger
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.request_guards import MISSING_REQUEST, cross_site_state_change_blocked
from src.api.schemas.channels import (
    DMChannelResponse,
    RecipientResponse,
    DMChannelCreateRequest,
    NotesChannelResponse,
)
from src.api.schemas.common import SnowflakeID
from src.core.database import cached
from src.core.messaging.exceptions import (
    ConversationAccessDeniedError,
    ConversationNotFoundError,
    InvalidRecipientError,
)
from .helpers import authenticated_cache_key, require_user_token


class ChannelMixin:
    @staticmethod
    def _cross_site_state_change_blocked(request: Optional[Request]) -> bool:
        """Reject a cross-site GET to a state-changing read.

        ``GET /@me/notes`` creates the caller's notes channel on first access,
        so it is a write behind a read verb. The session cookie is
        SameSite=Lax, which a top-level cross-site navigation STILL carries;
        the middleware's cookie-CSRF gate skips GET entirely. Delegates to the
        shared guard: ``Sec-Fetch-Site`` may only deny, and any presented
        Origin/Referer must match the exact CORS allowlist, so a ``same-site``
        sibling subdomain or a browser without fetch metadata cannot trigger
        the write by navigation either.
        """
        return cross_site_state_change_blocked(request)

    async def get_notes_channel(
        self,
        request: Request = MISSING_REQUEST,
        current_user: TokenInfo = Depends(get_current_user),
    ) -> NotesChannelResponse:
        require_user_token(current_user)
        if self._cross_site_state_change_blocked(request):
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": 403,
                        "message": "Cross-site state-changing request rejected",
                    }
                },
            )
        messaging = api.get_messaging()
        if not messaging:
            logger.error("Messaging module not available")
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {"code": 500, "message": "Messaging module not available"}
                },
            )

        try:
            try:
                if hasattr(messaging, "get_or_create_notes"):
                    channel = messaging.get_or_create_notes(current_user.user_id)
                else:
                    raise HTTPException(
                        status_code=501,
                        detail={
                            "error": {"code": 501, "message": "Notes not implemented"}
                        },
                    )

                return NotesChannelResponse(
                    id=SnowflakeID(channel.id),
                    channel_type="notes",
                    name="Personal Notes",
                    last_message_id=SnowflakeID(channel.last_message_id)
                    if channel.last_message_id
                    else None,
                    last_message_at=channel.last_message_at,
                )
            except HTTPException:
                raise
            except Exception as e:
                logger.error(
                    f"Failed to get/create notes for user {current_user.user_id}: {e}",
                    exc_info=True,
                )
                raise HTTPException(
                    status_code=500,
                    detail={"error": {"code": 500, "message": "Internal server error"}},
                )
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Unexpected error in get_notes_channel for user {current_user.user_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

    @cached(
        ttl=5,
        prefix="user_dm_channels_api",
        key_builder=authenticated_cache_key("user_dm_channels_api"),
        l1_ttl=2,
    )
    def get_dm_channels(
        self,
        current_user: TokenInfo = Depends(get_current_user),
    ) -> List[DMChannelResponse]:
        require_user_token(current_user)
        messaging = api.get_messaging()
        if not messaging:
            logger.error("Messaging module not available")
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {"code": 500, "message": "Messaging module not available"}
                },
            )

        def _conversation_type(conv) -> str:
            """Normalise the stored conversation type to its wire value.

            Conversation rows carry the ``ConversationType`` enum (or the
            bare string on legacy/dict rows). Comparing the raw attribute to
            ``"dm"`` therefore never matched an enum-typed row and the DM
            list was always empty.
            """
            conv_type = getattr(conv, "conversation_type", None)
            conv_type = getattr(conv_type, "value", conv_type)
            return str(conv_type).lower() if conv_type is not None else ""

        def _dm_recipient_id(conv):
            """Resolve the other participant of a 1:1 DM, or None.

            ``get_dm_channels`` (when a deployment provides it) already
            stamps ``recipient_id``; the plain ``Conversation`` fallback has
            no such field, so the pair is read from the participant rows.
            Only a genuine two-party DM yields a recipient, so a malformed/
            oversized row is left blank rather than naming an arbitrary
            member.
            """
            stamped = getattr(conv, "recipient_id", None)
            if stamped:
                return stamped
            try:
                participant_ids = messaging.get_participant_ids(conv.id)
            except Exception as e:
                logger.debug(
                    f"Failed to resolve participants for DM {getattr(conv, 'id', '?')}: {e}"
                )
                return None
            others = []
            for participant_id in participant_ids or []:
                try:
                    participant_id = int(participant_id)
                except (TypeError, ValueError):
                    continue
                if participant_id != int(current_user.user_id):
                    others.append(participant_id)
            return others[0] if len(others) == 1 else None

        try:
            channels = []
            if hasattr(messaging, "get_dm_channels"):
                channels = messaging.get_dm_channels(current_user.user_id)
            elif hasattr(messaging, "get_conversations"):
                channels = [
                    c
                    for c in (messaging.get_conversations(current_user.user_id) or [])
                    if _conversation_type(c) == "dm"
                ]
            else:
                channels = []

            auth = api.get_auth()
            result = []

            if channels:
                # Resolve each DM's counterpart once; the response builder
                # below reuses the map instead of re-querying participants.
                recipients = {ch.id: _dm_recipient_id(ch) for ch in channels}
                recipient_ids = [rid for rid in recipients.values() if rid]

                users_map = {}
                bulk_ok = False
                if recipient_ids and auth:
                    try:
                        users_map = auth.get_user_profiles_bulk(recipient_ids)
                        bulk_ok = True
                    except Exception as e:
                        logger.debug(
                            f"Bulk profile fetch failed for DM recipients: {e}"
                        )

                for ch in channels:
                    try:
                        rid = recipients.get(ch.id)
                        recipient_username = None
                        if rid and auth:
                            user_data = users_map.get(str(rid))
                            if user_data:
                                recipient_username = user_data.get("username")
                            elif not bulk_ok:
                                # Only fall back to per-recipient lookups when
                                # the bulk fetch failed outright. When it
                                # succeeded, a missing id means no such user
                                # (get_user_profiles_bulk already queried the
                                # DB for it), so a second lookup per channel
                                # would just repeat the same miss.
                                try:
                                    user = auth.get_user(rid)
                                    if user:
                                        recipient_username = user.username
                                except Exception as e:
                                    logger.debug(
                                        f"Failed to fetch user profile for {rid}: {e}"
                                    )

                        result.append(
                            DMChannelResponse(
                                id=SnowflakeID(ch.id),
                                channel_type="dm",
                                recipient_id=SnowflakeID(rid) if rid else None,
                                recipient=RecipientResponse(
                                    id=SnowflakeID(rid),
                                    username=recipient_username or f"User {rid}",
                                )
                                if rid
                                else None,
                                last_message_id=SnowflakeID(ch.last_message_id)
                                if hasattr(ch, "last_message_id") and ch.last_message_id
                                else None,
                            )
                        )
                    except Exception as e:
                        logger.debug(
                            f"Failed to process DM channel {getattr(ch, 'id', 'unknown')}: {e}"
                        )
                        continue

            return result
        except Exception as e:
            logger.error(
                f"Failed to get DM channels for user {current_user.user_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

    async def create_dm_channel(
        self,
        body: DMChannelCreateRequest,
        current_user: TokenInfo = Depends(get_current_user),
    ) -> DMChannelResponse:
        require_user_token(current_user)
        messaging = api.get_messaging()
        auth = api.get_auth()

        if not messaging:
            logger.error("Messaging module not available")
            raise HTTPException(
                status_code=500,
                detail={
                    "error": {"code": 500, "message": "Messaging module not available"}
                },
            )

        try:
            try:
                rid = int(body.recipient_id)
            except (ValueError, TypeError):
                logger.warning(
                    f"Invalid recipient ID format for DM: {body.recipient_id}"
                )
                raise HTTPException(
                    status_code=400,
                    detail={"error": {"code": 400, "message": "Invalid recipient ID"}},
                )

            # M5 FIX: reject self-DMs cleanly instead of letting the service
            # create (or confirm) a conversation with oneself.
            if rid == current_user.user_id:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "Cannot create a DM with yourself",
                        }
                    },
                )

            try:
                if hasattr(messaging, "get_or_create_dm"):
                    channel = messaging.get_or_create_dm(current_user.user_id, rid)
                elif hasattr(messaging, "create_dm"):
                    channel = messaging.create_dm(current_user.user_id, rid)
                else:
                    raise HTTPException(
                        status_code=501,
                        detail={
                            "error": {
                                "code": 501,
                                "message": "DM creation not implemented",
                            }
                        },
                    )

                recipient_username = None
                if auth:
                    try:
                        user = auth.get_user(rid)
                        if user:
                            recipient_username = user.username
                    except Exception as user_error:
                        logger.debug(f"DM recipient lookup failed: {user_error}")

                return DMChannelResponse(
                    id=SnowflakeID(channel.id),
                    channel_type="dm",
                    recipient_id=SnowflakeID(rid),
                    recipient=RecipientResponse(
                        id=SnowflakeID(rid),
                        username=recipient_username or f"User {rid}",
                    ),
                )
            except HTTPException:
                raise
            except InvalidRecipientError:
                # Typed mapping (L2): the service raises this for a
                # nonexistent recipient; keep the generic 404 so arbitrary ID
                # probing gains no extra signal.
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "User not found"}},
                )
            except ConversationNotFoundError:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "User not found"}},
                )
            except ConversationAccessDeniedError:
                logger.warning(
                    f"User {current_user.user_id} denied permission to DM user {rid}"
                )
                raise HTTPException(
                    status_code=403,
                    detail={
                        "error": {
                            "code": 403,
                            "message": "Cannot message this user",
                        }
                    },
                )

            except Exception as e:
                logger.error(
                    f"Failed to create DM channel with user {rid} for "
                    f"{current_user.user_id}: {e}",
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
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Unexpected error in create_dm_channel for recipient {body.recipient_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )
