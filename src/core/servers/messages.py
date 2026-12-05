"""Message operations - send messages, get messages, audit log."""

from typing import Any, Dict, List, Optional

from src.core.base import SnowflakeID

from .models import AuditLogEntry, AuditLogAction

_manager: Any = None


def _get_manager() -> Any:
    """Get the server manager instance."""
    global _manager
    if _manager is None:
        from . import _get_manager as _get_global_manager

        _manager = _get_global_manager()
    return _manager


def send_channel_message(
    user_id: SnowflakeID,
    channel_id: SnowflakeID,
    content: str,
    attachments: Optional[List[Dict[str, Any]]] = None,
    reply_to_id: Optional[SnowflakeID] = None,
) -> Any:
    """Send a message to a text channel."""
    return _get_manager().send_channel_message(
        user_id, channel_id, content, attachments, reply_to_id
    )


def check_channel_slowmode(
    user_id: SnowflakeID,
    channel_id: SnowflakeID,
    channel: Optional[Any] = None,
    permissions: Optional[Dict[str, bool]] = None,
) -> Optional[float]:
    """Return the seconds *user_id* must wait before posting, or None.

    The REST send route reaches the servers manager through this module, so
    the gate has to be proxied here as well as defined on the manager. When
    only the manager had it, the route's ``getattr`` probe found nothing and
    a member could post as fast as they liked in a slow channel.

    ``channel`` is forwarded unchanged so a send path that already resolved
    the channel does not make the gate resolve it again. ``permissions`` is
    forwarded unchanged as well, so a caller that already resolved the
    member's permissions does not make the gate resolve them again.
    """
    gate = _get_manager().check_channel_slowmode
    # Only forward the pre-resolved channel / permissions when they were
    # actually supplied, so manager implementations (and test doubles) that
    # predate the optional arguments keep working through this proxy.
    if channel is None and permissions is None:
        return gate(user_id, channel_id)
    kwargs: Dict[str, Any] = {}
    if channel is not None:
        kwargs["channel"] = channel
    if permissions is not None:
        kwargs["permissions"] = permissions
    return gate(user_id, channel_id, **kwargs)


def get_channel_messages(
    user_id: SnowflakeID,
    channel_id: SnowflakeID,
    limit: int = 50,
    before_id: Optional[SnowflakeID] = None,
    after_id: Optional[SnowflakeID] = None,
) -> List[Any]:
    """Get messages from a text channel."""
    return _get_manager().get_channel_messages(
        user_id, channel_id, limit, before_id, after_id
    )


def get_audit_log(
    user_id: SnowflakeID,
    server_id: SnowflakeID,
    limit: int = 50,
    action_type: Optional[AuditLogAction] = None,
    before_id: Optional[SnowflakeID] = None,
) -> List[AuditLogEntry]:
    """Get audit log entries for a server."""
    return _get_manager().get_audit_log(
        user_id, server_id, limit, action_type, before_id
    )
