"""Absolute lifetime ceiling for rolling session credentials.

``expires_at`` is an *idle* window: both the verifier and ``refresh_session``
push it forward on every use. A bearer that is used often enough therefore
never expires. That is a session-lifecycle gap distinct from cookie flags: an
attacker who keeps a stolen credential warm retains authenticated access
indefinitely. This module supplies the single, clock-explicit predicate used
by every session-consuming path to cap the total lifetime from ``created_at``.
"""

from typing import Optional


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
