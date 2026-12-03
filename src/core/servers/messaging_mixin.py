"""Channel messaging operations mixin."""

from typing import Any, Dict, List, Optional

from src.core.base import SnowflakeID


class MessagingMixin:
    """Mixin for channel messaging operations.

    Provides: send_channel_message, get_channel_messages
    """

    _manager: Any = None

    def send_channel_message(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        content: str,
        attachments: Optional[List[Dict[str, Any]]] = None,
        reply_to_id: Optional[SnowflakeID] = None,
    ) -> Any:
        """Send a message to a text channel."""
        return self._manager.send_channel_message(
            user_id, channel_id, content, attachments, reply_to_id
        )

    def check_channel_slowmode(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        channel: Optional[Any] = None,
        permissions: Optional[Dict[str, bool]] = None,
    ) -> Optional[float]:
        """Return the seconds *user_id* must wait before posting, or None.

        The public manager is what the API resolves, and the REST send route
        probes it for this gate before publishing; without the proxy the
        ``getattr`` came back empty and a member could ignore a slow channel
        entirely. The interval and the staff exemptions come from the
        sub-manager, so both send paths stay identical.

        ``channel`` is the already-resolved channel the REST send path
        carries. It is forwarded only when supplied so older two-argument
        manager stubs keep working; the sub-manager validates its id. The
        same applies to ``permissions``: both are optional and both are
        forwarded to the manager when the REST path provides them.
        """
        if channel is None and permissions is None:
            return self._manager.check_channel_slowmode(user_id, channel_id)
        if permissions is None:
            return self._manager.check_channel_slowmode(
                user_id, channel_id, channel=channel
            )
        if channel is None:
            return self._manager.check_channel_slowmode(
                user_id, channel_id, permissions=permissions
            )
        return self._manager.check_channel_slowmode(
            user_id, channel_id, channel=channel, permissions=permissions
        )

    def get_channel_messages(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        limit: int = 50,
        before_id: Optional[SnowflakeID] = None,
        after_id: Optional[SnowflakeID] = None,
    ) -> List[Any]:
        """Get messages from a text channel."""
        return self._manager.get_channel_messages(
            user_id, channel_id, limit, before_id, after_id
        )
