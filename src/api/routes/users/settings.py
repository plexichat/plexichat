"""
Settings mixin - User messaging settings route handlers.
"""

from fastapi import HTTPException, Depends

import src.api as api
import utils.logger as logger
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.schemas.messages import (
    MessagingSettingsResponse,
    MessagingSettingsUpdateRequest,
)
from src.core.database import cached
from src.core.database.cache.operations import invalidate_cached
from .helpers import authenticated_cache_key, require_user_token

# PATCH /@me/messaging-settings forwards every key returned by ``model_dump``
# to ``update_user_message_settings(**update_data)``. Keep the writable field
# set explicit at the boundary: a widened schema (``extra='allow'``) or a
# direct handler call must not turn this PATCH into a mass-assignment primitive
# (``is_admin``, ``role``, ``permissions``, ``user_id``, ...).
_MESSAGING_SETTINGS_UPDATE_FIELDS = frozenset(
    {
        "read_receipts_enabled",
        "typing_indicators_enabled",
        "compact_messages_enabled",
        "allow_dms_from",
        "auto_create_dms",
        "max_message_length",
        "max_attachment_size",
        "max_attachments_per_message",
    }
)


class SettingsMixin:
    @cached(
        ttl=60,
        prefix="messaging_settings_api",
        key_builder=authenticated_cache_key("messaging_settings_api"),
    )
    def get_messaging_settings(
        self,
        current_user: TokenInfo = Depends(get_current_user),
    ) -> MessagingSettingsResponse:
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

        try:
            settings = messaging.get_user_message_settings(current_user.user_id)
            return settings
        except Exception as e:
            logger.error(
                f"Failed to get messaging settings for user {current_user.user_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

    async def update_messaging_settings(
        self,
        body: MessagingSettingsUpdateRequest,
        current_user: TokenInfo = Depends(get_current_user),
    ) -> MessagingSettingsResponse:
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

        try:
            update_data = body.model_dump(exclude_unset=True)
            unknown = set(update_data) - _MESSAGING_SETTINGS_UPDATE_FIELDS
            if unknown:
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "Invalid messaging settings fields",
                        }
                    },
                )
            settings = messaging.update_user_message_settings(
                user_id=current_user.user_id, **update_data
            )
            # Mirror the routes/settings.py pattern: a write must invalidate
            # the cached GET for the same credential or PATCH-then-GET serves
            # stale data for up to the cache TTL. Use the same key builder as
            # the cached GET so the write clears the exact entry it populated.
            invalidate_cached(
                authenticated_cache_key("messaging_settings_api")(
                    current_user=current_user
                )
            )
            return MessagingSettingsResponse.model_validate(settings)
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Failed to update messaging settings for user {current_user.user_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )
