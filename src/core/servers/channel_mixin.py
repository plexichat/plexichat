"""Channel operations mixin."""

from typing import Any, List, Optional

from src.core.base import SnowflakeID

from .models import Channel, ChannelCategory, ChannelType


class ChannelMixin:
    """Mixin for channel operations.

    Provides: create_channel, create_category, get_channel, get_channels,
    update_channel, delete_channel, move_channel
    """

    _manager: Any = None

    def channel_exists(
        self, channel_id: SnowflakeID, include_deleted: bool = True
    ) -> bool:
        """Check if a channel exists by ID (membership-agnostic)."""
        return self._manager.channel_exists(channel_id, include_deleted=include_deleted)

    def get_channel_conversation_id(
        self, channel_id: SnowflakeID
    ) -> Optional[SnowflakeID]:
        """Membership-agnostic lookup of the conversation linked to a channel.

        The module-level ``servers.get_channel_conversation_id`` wrapper and
        the message-CRUD channel-scope helpers call this on the live
        ``ServersManager``; without the delegation every such lookup raised
        ``AttributeError`` (swallowed into scope ``{channel_id}``) and all
        message reads/edits/deletes on server channels 404'd.
        """
        getter = getattr(self._manager, "get_channel_conversation_id", None)
        if getter is None:
            return None
        return getter(channel_id)

    def ensure_channel_conversation(
        self, channel_id: SnowflakeID
    ) -> Optional[SnowflakeID]:
        """Return a channel's conversation, repairing a dangling link."""
        repair = getattr(self._manager, "ensure_channel_conversation", None)
        if repair is None:
            return None
        return repair(channel_id)

    def repair_dangling_channel_conversations(self) -> int:
        """Repair every live channel whose conversation link is missing."""
        repair = getattr(self._manager, "repair_dangling_channel_conversations", None)
        if repair is None:
            return 0
        return repair()

    def get_channel_by_conversation(
        self, conversation_id: SnowflakeID
    ) -> Optional[dict]:
        """Membership-agnostic reverse lookup: server channel for a conversation."""
        lookup = getattr(self._manager, "get_channel_by_conversation", None)
        if lookup is None:
            return None
        return lookup(conversation_id)

    def get_channels_by_conversations(self, conversation_ids: Any) -> Any:
        """Bulk reverse lookup: the server channels backing a page's conversations."""
        lookup = getattr(self._manager, "get_channels_by_conversations", None)
        if lookup is None:
            return {}
        return lookup(conversation_ids)

    def create_channel(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        name: str,
        channel_type: ChannelType = ChannelType.TEXT,
        category_id: Optional[SnowflakeID] = None,
        topic: Optional[str] = None,
        nsfw: bool = False,
        slowmode_seconds: int = 0,
        read_receipts_enabled: bool = True,
    ) -> Channel:
        """Create a new channel in a server."""
        return self._manager.create_channel(
            user_id,
            server_id,
            name,
            channel_type,
            category_id,
            topic,
            nsfw,
            slowmode_seconds,
            read_receipts_enabled,
        )

    def create_category(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        name: str,
    ) -> ChannelCategory:
        """Create a new channel category."""
        return self._manager.create_category(user_id, server_id, name)

    def get_channel(
        self, channel_id: SnowflakeID, user_id: SnowflakeID
    ) -> Optional[Channel]:
        """Get a channel by ID if user has access."""
        # Delegate with canonical (channel_id, user_id) order.
        return self._manager.get_channel(channel_id, user_id)

    def get_channels(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        channel_type: Optional[ChannelType] = None,
    ) -> List[Channel]:
        """Get all channels in a server."""
        return self._manager.get_channels(user_id, server_id, channel_type)

    def update_channel(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        name: Optional[str] = None,
        topic: Optional[str] = None,
        nsfw: Optional[bool] = None,
        slowmode_seconds: Optional[int] = None,
        read_receipts_enabled: Optional[bool] = None,
        category_id: Optional[SnowflakeID] = None,
        position: Optional[int] = None,
    ) -> Channel:
        """Update channel settings."""
        return self._manager.update_channel(
            user_id,
            channel_id,
            name,
            topic,
            nsfw,
            slowmode_seconds,
            read_receipts_enabled,
            category_id,
            position,
        )

    def delete_channel(self, user_id: SnowflakeID, channel_id: SnowflakeID) -> bool:
        """Delete a channel."""
        return self._manager.delete_channel(user_id, channel_id)

    def get_channel_topic_history(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        limit: int = 20,
    ) -> List[Any]:
        """Return recent topic changes for a channel the caller can view."""
        return self._manager.get_channel_topic_history(user_id, channel_id, limit)

    def move_channel(
        self, user_id: SnowflakeID, channel_id: SnowflakeID, position: int
    ) -> Channel:
        """Move a channel to a new position."""
        return self._manager.move_channel(user_id, channel_id, position)
