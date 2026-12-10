"""Shared validators for presence status and custom-emoji fields.

Status and emoji arrive from several entry points (the REST route, the
WebSocket handler and background jobs). Validating in one place means every
caller gets the same bounds: a status must be one of the known states, and an
emoji must be a short, control-character-free token that cannot break a log
line or a downstream payload.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Optional, Union

from src.core.security.errors import TextRejected
from src.core.security.hardening import HardeningViolation, reject_control_characters
from src.core.security.policies import check_text

from .models import UserStatus

VALID_STATUSES = frozenset(status.value for status in UserStatus)
MAX_EMOJI_CHARS = 64
MAX_STATUS_TEXT_CHARS = 128

#: Closed set of client-selectable custom-status lifetimes. A client may send
#: one of these tokens or an explicit ISO-8601 instant; nothing else is
#: accepted. Keep this table in sync with the duration control in the web
#: client (``src/settings.html``).
CUSTOM_STATUS_EXPIRY_PRESETS = {
    "30m": 30 * 60 * 1000,
    "1h": 60 * 60 * 1000,
    "4h": 4 * 60 * 60 * 1000,
    "8h": 8 * 60 * 60 * 1000,
    "1d": 24 * 60 * 60 * 1000,
    "7d": 7 * 24 * 60 * 60 * 1000,
}
#: A custom status may live at most 7 days from now.
MAX_CUSTOM_STATUS_EXPIRY_MS = 7 * 24 * 60 * 60 * 1000
#: Longest accepted expiry token (an ISO instant fits comfortably).
MAX_EXPIRY_TOKEN_CHARS = 64


def _reject_markup(text: str, field: str) -> str:
    """Refuse HTML metacharacters in a value that is re-emitted to clients.

    Custom-status text and emoji are rendered by profile/presence consumers, so
    they are plain text, never markup. The REST presence schema already
    enforces this through the ``ui_text`` policy, but the manager and the
    WebSocket path only banned control characters -- ``<img onerror=...>`` was
    persisted and broadcast verbatim. Apply the same policy at this shared
    boundary so every entry point agrees on the invariant.
    """
    try:
        return check_text("ui_text", text, field)
    except TextRejected as exc:
        raise HardeningViolation(str(exc)) from exc


def validate_status(value: Union[UserStatus, str]) -> UserStatus:
    """Return the matching :class:`UserStatus`, refusing any other value."""
    if isinstance(value, UserStatus):
        return value
    text = reject_control_characters(str(value or "").strip().lower(), "status")
    if text not in VALID_STATUSES:
        raise HardeningViolation("invalid presence status")
    return UserStatus(text)


def validate_emoji(value: Optional[str]) -> Optional[str]:
    """Return a bounded, control-character-free custom emoji (or ``None``)."""
    if value is None:
        return None
    text = reject_control_characters(str(value).strip(), "custom_emoji")
    if not text:
        return None
    if len(text) > MAX_EMOJI_CHARS:
        raise HardeningViolation("custom_emoji exceeds the length limit")
    if any(character.isspace() for character in text):
        raise HardeningViolation("custom_emoji must not contain whitespace")
    return _reject_markup(text, "custom_emoji")


def validate_status_text(
    value: Optional[str], maximum: int = MAX_STATUS_TEXT_CHARS
) -> str:
    """Return a bounded, control-character-free custom status text.

    An empty string is preserved (an emoji-only status stores empty text); a
    too-long value or any C0/DEL control character is refused outright rather
    than silently truncated, so a hostile status cannot forge a log/WS frame.
    """
    if value is None:
        return ""
    text = reject_control_characters(str(value).strip(), "custom_status")
    if len(text) > maximum:
        raise HardeningViolation("custom_status exceeds the length limit")
    return _reject_markup(text, "custom_status")


def resolve_custom_status_expiry(
    value: Optional[str], now_ms: Optional[int] = None
) -> Optional[int]:
    """Resolve a custom-status expiry token to a bounded epoch-ms instant.

    ``value`` is either ``None``/empty (no expiry), one of the closed preset
    tokens in :data:`CUSTOM_STATUS_EXPIRY_PRESETS`, or an ISO-8601 instant.
    The result must be strictly in the future and at most 7 days ahead, so a
    hostile caller cannot pin a status forever or push it past the column's
    safe range. Anything else is refused with :class:`HardeningViolation`,
    matching the other presence boundary validators.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        raise HardeningViolation("custom_status_expiry must be a string")
    text = value.strip()
    if not text:
        return None
    if len(text) > MAX_EXPIRY_TOKEN_CHARS:
        raise HardeningViolation("custom_status_expiry exceeds the length limit")
    if any(ord(character) < 0x20 or ord(character) == 0x7F for character in text):
        raise HardeningViolation("custom_status_expiry contains control characters")

    if now_ms is None:
        now_ms = int(time.time() * 1000)

    preset_offset = CUSTOM_STATUS_EXPIRY_PRESETS.get(text.lower())
    if preset_offset is not None:
        expires_at = now_ms + preset_offset
    else:
        candidate = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
        try:
            parsed = datetime.fromisoformat(candidate)
        except ValueError:
            raise HardeningViolation(
                "custom_status_expiry must be a preset or an ISO-8601 instant"
            ) from None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        try:
            expires_at = int(parsed.timestamp() * 1000)
        except (OverflowError, OSError, ValueError):
            raise HardeningViolation("custom_status_expiry is out of range") from None

    if expires_at <= now_ms:
        raise HardeningViolation("custom_status_expiry must be in the future")
    if expires_at > now_ms + MAX_CUSTOM_STATUS_EXPIRY_MS:
        raise HardeningViolation("custom_status_expiry must be within 7 days")
    return expires_at


__all__ = [
    "VALID_STATUSES",
    "MAX_EMOJI_CHARS",
    "MAX_STATUS_TEXT_CHARS",
    "CUSTOM_STATUS_EXPIRY_PRESETS",
    "MAX_CUSTOM_STATUS_EXPIRY_MS",
    "validate_status",
    "validate_emoji",
    "validate_status_text",
    "resolve_custom_status_expiry",
]
