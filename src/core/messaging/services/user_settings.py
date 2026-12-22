"""
User settings service - Business logic for user message settings.
"""

from typing import Any, Dict, List, Optional

from ..models import ALLOW_DMS_FROM_POLICIES, UserMessageSettings
from ..repositories.user_settings import UserSettingsRepository
from .base import BaseService
from src.core.base import SnowflakeID
from src.core.database import cached
from src.core.security.hardening import SNOWFLAKE_MAX, bounded_int


class UserSettingsService(BaseService):
    """Service for user message settings operations."""

    def __init__(self, db: Any) -> None:
        super().__init__(db)
        self._repo = UserSettingsRepository(db)

    def get_message_settings(self, user_id: SnowflakeID) -> UserMessageSettings:
        """Get user's message settings (cached)."""
        cache_key = ("msg_settings", user_id)

        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached

        row = self._repo.get_message_settings(user_id)

        if row:
            result = self._repo.row_to_message_settings(row)
        else:
            result = UserMessageSettings(user_id=user_id)

        self._cache_set(cache_key, result)
        return result

    def update_message_settings(
        self,
        user_id: SnowflakeID,
        allow_dms_from: Optional[str] = None,
        auto_create_dms: Optional[bool] = None,
        max_message_length: Optional[int] = None,
        max_attachment_size: Optional[int] = None,
        max_attachments_per_message: Optional[int] = None,
        read_receipts_enabled: Optional[bool] = None,
        typing_indicators_enabled: Optional[bool] = None,
        compact_messages_enabled: Optional[bool] = None,
    ) -> UserMessageSettings:
        """Update user's message settings."""
        current = self.get_message_settings(user_id)

        if allow_dms_from is not None:
            # ``allow_dms_from`` is a privacy control, not free text. Reject an
            # unrecognized policy at the write boundary instead of persisting a
            # value the DM gates cannot interpret (they fail closed, but the
            # user would silently keep a setting that does nothing).
            normalized_dms = str(allow_dms_from).strip().lower()
            if normalized_dms not in ALLOW_DMS_FROM_POLICIES:
                raise ValueError(
                    "allow_dms_from must be one of: "
                    + ", ".join(ALLOW_DMS_FROM_POLICIES)
                )
            allow_dms_from = normalized_dms

        new_dms = (
            allow_dms_from if allow_dms_from is not None else current.allow_dms_from
        )
        new_auto = (
            auto_create_dms if auto_create_dms is not None else current.auto_create_dms
        )
        new_length = (
            max_message_length
            if max_message_length is not None
            else current.max_message_length
        )
        new_att_size = (
            max_attachment_size
            if max_attachment_size is not None
            else current.max_attachment_size
        )
        new_att_count = (
            max_attachments_per_message
            if max_attachments_per_message is not None
            else current.max_attachments_per_message
        )
        # These three values are persisted into signed 64-bit INTEGER columns
        # and later used as ceilings, so they must stay within that range:
        # a value past 2**63-1 raises at the DB bind (a 500), and a negative
        # one inverts the ceiling check. ``None`` keeps "use the default".
        new_length = (
            None
            if new_length is None
            else bounded_int(
                new_length, "max_message_length", minimum=0, maximum=SNOWFLAKE_MAX
            )
        )
        new_att_size = (
            None
            if new_att_size is None
            else bounded_int(
                new_att_size, "max_attachment_size", minimum=0, maximum=SNOWFLAKE_MAX
            )
        )
        new_att_count = (
            None
            if new_att_count is None
            else bounded_int(
                new_att_count,
                "max_attachments_per_message",
                minimum=0,
                maximum=SNOWFLAKE_MAX,
            )
        )
        new_read_receipts = (
            read_receipts_enabled
            if read_receipts_enabled is not None
            else current.read_receipts_enabled
        )
        new_typing = (
            typing_indicators_enabled
            if typing_indicators_enabled is not None
            else current.typing_indicators_enabled
        )
        new_compact = (
            compact_messages_enabled
            if compact_messages_enabled is not None
            else current.compact_messages_enabled
        )

        # Resolve existence once: the same probe gates the no-op short-circuit
        # and the write branch below. A stored row whose fully resolved values
        # are unchanged needs no write, no cache invalidation and no re-read.
        exists = self._repo.message_settings_exists(user_id)
        if exists and (
            new_dms == current.allow_dms_from
            and new_auto == current.auto_create_dms
            and new_length == current.max_message_length
            and new_att_size == current.max_attachment_size
            and new_att_count == current.max_attachments_per_message
            and new_read_receipts == current.read_receipts_enabled
            and new_typing == current.typing_indicators_enabled
            and new_compact == current.compact_messages_enabled
        ):
            # A repeated/no-op save used to rewrite the unchanged row, evict
            # the cached settings and re-read them from the DB on every
            # request. Return the already-resolved value without any write,
            # invalidation or recompute.
            return current

        if exists:
            self._repo.update_message_settings(
                user_id,
                new_dms,
                new_auto,
                new_length,
                new_att_size,
                new_att_count,
                new_read_receipts,
                new_typing,
                new_compact,
            )
        else:
            self._repo.create_message_settings(
                user_id,
                new_dms,
                new_auto,
                new_length,
                new_att_size,
                new_att_count,
                new_read_receipts,
                new_typing,
                new_compact,
            )

        # Invalidate cache
        self._cache_invalidate(("msg_settings", user_id))

        return self.get_message_settings(user_id)

    @cached(ttl=300, prefix="user_exists")
    def user_exists(self, user_id: SnowflakeID) -> bool:
        """Check if a user exists."""
        return self._repo.user_exists(user_id)

    @cached(ttl=300, prefix="users_exist_batch")
    def users_exist_batch(self, user_ids: List[SnowflakeID]) -> Dict[SnowflakeID, bool]:
        """Check if multiple users exist (batch operation)."""
        return self._repo.users_exist_batch(user_ids)
