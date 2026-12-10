import utils.config as config
from src.api.schemas.servers import (
    ServerResponse,
    ChannelResponse,
    AutomodRuleResponse,
    AutomodRuleAction,
)
from src.api.schemas.common import SnowflakeID

# Non-admin server list/detail reads echo stored free text; scrub it
# on read so a legacy row with a pasted credential cannot leak.
from src.core.telemetry.scrubbing import redact_secrets

DEFAULT_ICON_SIZE_LIMIT = 2 * 1024 * 1024


def _server_to_response(server) -> ServerResponse:
    default_channel_id = getattr(server, "default_channel_id", None)
    icon_url = getattr(server, "icon_url", None)
    return ServerResponse(
        id=SnowflakeID(server.id),
        name=redact_secrets(server.name),
        description=redact_secrets(getattr(server, "description", None)),
        icon_url=icon_url,
        owner_id=SnowflakeID(server.owner_id),
        member_count=getattr(server, "member_count", 0),
        default_channel_id=SnowflakeID(default_channel_id)
        if default_channel_id
        else None,
        verification_level=getattr(server, "verification_level", 0),
        default_message_notifications=getattr(
            server, "default_message_notifications", 0
        ),
        max_reactions_per_message=getattr(server, "max_reactions_per_message", 20),
        created_at=server.created_at,
    )


def _effective_channel_mute(override, now_ms=None):
    """Resolve a stored channel override to (muted, muted_until_ms).

    An expired timed mute is not effective; an indefinite mute
    (``muted_until`` null) stays muted until explicitly unmuted.
    """
    if override is None:
        return False, None
    level = getattr(override, "level", None)
    level_value = getattr(level, "value", level)
    if str(level_value) not in ("muted", "nothing"):
        return False, None
    muted_until = getattr(override, "muted_until", None)
    if now_ms is None:
        import time

        now_ms = int(time.time() * 1000)
    try:
        muted_until_int = int(muted_until) if muted_until is not None else None
    except (TypeError, ValueError):
        return False, None
    if muted_until_int is not None and muted_until_int <= now_ms:
        return False, None
    return True, muted_until_int


def _channel_to_response(
    channel, notification_override=None, now_ms=None
) -> ChannelResponse:
    channel_type = getattr(channel, "channel_type", None)
    if channel_type is not None and hasattr(channel_type, "value"):
        channel_type = channel_type.value

    # Fall back to attributes a builder may have stamped on the channel
    # itself, then to the explicit override passed by the list route.
    if notification_override is None and (
        getattr(channel, "notification_muted", None) is not None
        or getattr(channel, "notification_muted_until", None) is not None
    ):
        notification_muted = bool(getattr(channel, "notification_muted", False))
        notification_muted_until = getattr(channel, "notification_muted_until", None)
        if notification_muted_until is not None:
            try:
                notification_muted_until = int(notification_muted_until)
            except (TypeError, ValueError):
                notification_muted_until = None
    else:
        notification_muted, notification_muted_until = _effective_channel_mute(
            notification_override, now_ms=now_ms
        )

    return ChannelResponse(
        id=SnowflakeID(channel.id),
        server_id=SnowflakeID(channel.server_id),
        name=redact_secrets(channel.name),
        channel_type=channel_type or "text",
        topic=redact_secrets(getattr(channel, "topic", None)),
        position=getattr(channel, "position", 0),
        category_id=SnowflakeID(channel.category_id)
        if getattr(channel, "category_id", None)
        else None,
        nsfw=getattr(channel, "nsfw", False),
        slowmode_seconds=getattr(channel, "slowmode_seconds", 0),
        read_receipts_enabled=getattr(channel, "read_receipts_enabled", True),
        created_at=channel.created_at,
        notification_muted=notification_muted,
        notification_muted_until=notification_muted_until,
        recipient_id=None,
        recipient=None,
    )


def _automod_rule_to_response(rule) -> AutomodRuleResponse:
    return AutomodRuleResponse(
        id=SnowflakeID(rule.id),
        server_id=SnowflakeID(rule.server_id),
        name=redact_secrets(rule.name),
        rule_type=rule.rule_type.value
        if hasattr(rule.rule_type, "value")
        else str(rule.rule_type),
        enabled=bool(rule.enabled),
        config=redact_secrets(rule.config),
        actions=[
            AutomodRuleAction(
                action_type=a.action_type.value
                if hasattr(a.action_type, "value")
                else str(a.action_type),
                duration_seconds=a.duration_seconds,
                reason=redact_secrets(a.reason),
                notify_user=a.notify_user,
                metadata=redact_secrets(a.metadata or {}),
            )
            for a in (rule.actions or [])
        ],
        exempt_roles=[SnowflakeID(r) for r in (rule.exempt_roles or [])],
        applied_roles=[
            SnowflakeID(r) for r in (getattr(rule, "applied_roles", []) or [])
        ],
        exempt_channels=[SnowflakeID(c) for c in (rule.exempt_channels or [])],
        priority=rule.priority,
        check_all=bool(rule.check_all),
        created_at=rule.created_at,
        updated_at=rule.updated_at,
        created_by=SnowflakeID(rule.created_by),
    )


def _get_icon_size_limit() -> int:
    """Return the configured maximum server-icon upload size in bytes.

    The value is used as a hard ceiling when reading the upload body, so it
    must always be a positive int: a misconfigured (string, zero, negative or
    missing) value must never turn into a negative ``read(n)`` — which would
    make ``UploadFile.read`` materialise the entire part into memory — or a
    ``TypeError`` that bypasses the guard. Fail closed to the safe default.
    """
    try:
        media_config = config.get("media", {}) or {}
        size_limits = media_config.get("size_limits", {}) or {}
        limit = int(size_limits.get("icon", DEFAULT_ICON_SIZE_LIMIT))
        return limit if limit > 0 else DEFAULT_ICON_SIZE_LIMIT
    except (TypeError, ValueError, AttributeError):
        return DEFAULT_ICON_SIZE_LIMIT
    except Exception:
        return DEFAULT_ICON_SIZE_LIMIT
