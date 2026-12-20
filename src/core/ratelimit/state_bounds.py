"""Semantic bounds for peer-written rate-limit bucket state.

The relational and Valkey backends share one bucket document between workers:
whichever worker last evaluated a request rewrites the counters, windows and
reset deadlines, and every sibling reads them back. The storage decoders bound
the *shape* of that document (bytes, depth, node/key counts, finite floats) but
not the meaning of the limiter-owned fields. A peer -- or any client with write
access to the shared table/cache -- could therefore plant a finite but
out-of-range value: a negative counter never exhausts a limit, and a deadline
centuries ahead never resets, so one corrupt write pins or disables that bucket
on every worker.

Only the limiter-owned fields are normalised here; caller-defined custom
counter fields are left untouched. Values that cannot be interpreted fall back
to the same defaults a missing field uses, and deadlines are capped at the
furthest point a healthy peer clock could have written.
"""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional

#: Cross-worker wall-clock tolerance. Matches the gateway/presence horizon.
MAX_CLOCK_SKEW_SECONDS = 60.0
#: Same ceiling as manager.validation.MAX_LIMIT: every configured limit is at
#: most this, so a stored counter above it is corrupt (duplicated here so the
#: storage layer can import this module without the manager package).
MAX_STATE_COUNTER = 50_000_000
#: Longest window any validated RateLimitConfig may use (one day).
MAX_STATE_WINDOW_SECONDS = 86_400.0
#: Hard ceiling on list entries inspected (matches the decoders' sequence cap).
MAX_STATE_ITEMS = 512
_MAX_INT_BITS = 64


def _finite_number(value: Any) -> Optional[float]:
    """Coerce a JSON scalar to a finite float, or return ``None``.

    Booleans are never numbers here, and an int wider than 64 bits cannot be a
    legitimate stamp/count (the decoders reject those too).
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, int) and value.bit_length() > _MAX_INT_BITS:
        return None
    try:
        numeric = float(value)
    except (OverflowError, ValueError):
        return None
    return numeric if math.isfinite(numeric) else None


def bounded_counter(value: Any, limit: int = MAX_STATE_COUNTER) -> int:
    """Return ``value`` as an int clamped to ``[0, limit]``.

    A negative counter is the dangerous direction -- it can never exhaust a
    limit -- so it becomes zero. An unparseable value becomes zero too, which
    is the same default a missing counter has.
    """
    numeric = _finite_number(value)
    ceiling = MAX_STATE_COUNTER
    if isinstance(limit, int) and not isinstance(limit, bool):
        ceiling = min(ceiling, max(0, limit))
    if numeric is None:
        return 0
    return max(0, min(int(numeric), ceiling))


def bounded_deadline(
    value: Any,
    now: float,
    *,
    max_ahead: float,
    default: float,
) -> float:
    """Bound a peer-written deadline to at most ``now + max_ahead``.

    Past deadlines are returned unchanged: every caller resets an expired
    window on the next check, so only the future direction can pin one.
    """
    numeric = _finite_number(value)
    if numeric is None:
        return default
    ahead = max_ahead if math.isfinite(max_ahead) and max_ahead > 0 else 0.0
    return min(numeric, now + ahead)


def bounded_clock(value: Any, now: float) -> float:
    """Clamp a shared clock into ``[now, now + MAX_CLOCK_SKEW_SECONDS]``."""
    numeric = _finite_number(value)
    if numeric is None:
        return now
    return min(max(numeric, now), now + MAX_CLOCK_SKEW_SECONDS)


def bounded_timestamps(
    value: Any, now: float, window_seconds: float = MAX_STATE_WINDOW_SECONDS
) -> List[float]:
    """Keep only timestamps that can belong to a live window.

    Non-numeric entries (which used to raise inside the algorithm) and stamps
    beyond the skew horizon (which never expire and pin a sliding window) are
    dropped; entries older than the longest possible window are already
    expired and are dropped with them.
    """
    if not isinstance(value, (list, tuple)):
        return []
    horizon = now + MAX_CLOCK_SKEW_SECONDS
    window = window_seconds if math.isfinite(window_seconds) else 0.0
    floor = now - max(0.0, window) - MAX_CLOCK_SKEW_SECONDS
    result: List[float] = []
    for item in value[:MAX_STATE_ITEMS]:
        numeric = _finite_number(item)
        if numeric is None or numeric > horizon or numeric < floor:
            continue
        result.append(numeric)
    return result


def normalise_peer_state(state: Dict[str, Any], now: float) -> Dict[str, Any]:
    """Clamp every limiter-owned field of a decoded shared bucket in place.

    ``state`` is a fresh mapping decoded from the shared row/key, so mutating
    it cannot touch a caller's object. Custom counter fields are preserved
    exactly; only the reserved limiter fields are rewritten.
    """
    now = float(now)

    # The quota clock is the bucket's high-water refill stamp, bounded to the
    # skew horizon: a stamp centuries ahead would otherwise keep every quota
    # deadline in the future forever.
    last_update = _finite_number(state.get("last_update"))
    quota_now = now if last_update is None else bounded_clock(last_update, now)

    if "window_start" in state:
        state["window_start"] = bounded_deadline(
            state["window_start"],
            now,
            max_ahead=MAX_CLOCK_SKEW_SECONDS,
            default=now,
        )
    if "request_count" in state:
        state["request_count"] = bounded_counter(state["request_count"])
    if "timestamps" in state:
        state["timestamps"] = bounded_timestamps(state["timestamps"], now)
    if "water_level" in state:
        state["water_level"] = float(bounded_counter(state["water_level"]))
    if "last_leak" in state:
        state["last_leak"] = bounded_deadline(
            state["last_leak"],
            now,
            max_ahead=MAX_CLOCK_SKEW_SECONDS,
            default=now,
        )
    if "hourly_count" in state:
        state["hourly_count"] = bounded_counter(state["hourly_count"])
    if "hourly_reset" in state:
        state["hourly_reset"] = bounded_deadline(
            state["hourly_reset"],
            quota_now,
            max_ahead=3600.0,
            default=quota_now + 3600.0,
        )
    if "daily_count" in state:
        state["daily_count"] = bounded_counter(state["daily_count"])
    if "daily_reset" in state:
        state["daily_reset"] = bounded_deadline(
            state["daily_reset"],
            quota_now,
            max_ahead=86400.0,
            default=quota_now + 86400.0,
        )
    return state


__all__ = [
    "MAX_CLOCK_SKEW_SECONDS",
    "MAX_STATE_COUNTER",
    "MAX_STATE_ITEMS",
    "MAX_STATE_WINDOW_SECONDS",
    "bounded_clock",
    "bounded_counter",
    "bounded_deadline",
    "bounded_timestamps",
    "normalise_peer_state",
]
