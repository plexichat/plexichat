"""Absolute lifetime ceiling for rolling session credentials.

``expires_at`` is an *idle* window: both the verifier and ``refresh_session``
push it forward on every use. A bearer that is used often enough therefore
never expires. That is a session-lifecycle gap distinct from cookie flags: an
attacker who keeps a stolen credential warm retains authenticated access
indefinitely. This module supplies the single, clock-explicit predicate used
by every session-consuming path to cap the total lifetime from ``created_at``.
"""

from typing import Any, Optional

#: Fallback session lifetime when ``expire_hours`` is absent or malformed.
#: Kept at the historical 720h default the session-cookie fallback uses.
SESSION_EXPIRE_HOURS_DEFAULT = 720
#: One year, mirroring the session-cookie ``_MAX_EXPIRE_HOURS`` bound: a
#: configured session lifetime past this is implausible config, not a
#: lifetime to mint into ``expires_at`` (and thence the cookie Max-Age).
SESSION_EXPIRE_HOURS_MAX = 8760


def bounded_session_hours_or_none(
    value: Any, *, minimum: int = 1, maximum: int = SESSION_EXPIRE_HOURS_MAX
) -> Optional[int]:
    """Resolve a configured hour count only inside ``[minimum, maximum]``.

    Fail closed (``None``) for malformed values -- bool/None/junk/non-finite
    (``int(float("inf"))`` raises ``OverflowError``, which a bare
    ``(TypeError, ValueError)`` catch misses) -- and for validly typed but
    out-of-range values alike, mirroring the cookie-side
    ``_bounded_expire_hours`` / ``OAuthStateManager._config_int_in_range``.
    """
    if isinstance(value, bool) or value is None:
        return None
    try:
        resolved = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return resolved if minimum <= resolved <= maximum else None


def bounded_session_expire_hours(value: Any) -> int:
    """``expire_hours`` resolved fail-closed to the 720h default."""
    resolved = bounded_session_hours_or_none(value)
    return SESSION_EXPIRE_HOURS_DEFAULT if resolved is None else resolved


def resolve_session_expire_hours(sessions_config: Any, trusted: bool = False) -> int:
    """Session TTL in hours from a (possibly malformed) sessions config.

    A trusted device with a configured ``trusted_expire_hours`` uses it
    only when it resolves inside the bound; a malformed/out-of-range
    override disables the override (the historical null/absent semantics)
    and falls back to the bounded ``expire_hours``. A non-dict config
    resolves to the default instead of raising ``AttributeError``.
    """
    if not isinstance(sessions_config, dict):
        return SESSION_EXPIRE_HOURS_DEFAULT
    if trusted and sessions_config.get("trusted_expire_hours") is not None:
        trusted_hours = bounded_session_hours_or_none(
            sessions_config["trusted_expire_hours"]
        )
        if trusted_hours is not None:
            return trusted_hours
    return bounded_session_expire_hours(
        sessions_config.get("expire_hours", SESSION_EXPIRE_HOURS_DEFAULT)
    )


def absolute_session_expired(
    created_at: Optional[int],
    absolute_timeout_hours: Optional[int],
    now: int,
) -> bool:
    """True when a session has outlived its absolute lifetime.

    ``absolute_timeout_hours <= 0`` (or a missing/unparseable value) leaves the
    cap disabled, so deployments that deliberately opt out keep rolling-only
    behaviour. A missing/malformed ``created_at`` cannot be compared and is
    likewise not a denial -- the schema makes the column non-null, and denying
    a legacy row on an unreadable timestamp would lock users out.
    """
    if absolute_timeout_hours is None:
        return False
    try:
        hours = int(absolute_timeout_hours)
    except (TypeError, ValueError):
        return False
    if hours <= 0:
        return False
    if not isinstance(created_at, int) or isinstance(created_at, bool):
        return False
    if created_at <= 0:
        return False
    return int(now) >= int(created_at) + hours * 3600 * 1000
