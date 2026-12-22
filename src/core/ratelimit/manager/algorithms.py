"""Pure rate-limit algorithms.

These functions mutate a bucket-state dictionary in place and return the
outcome. Keeping them free of storage and manager dependencies makes them
straightforward to test and impossible to accidentally call with a live
backend reference.
"""

from typing import Any, Dict, Optional

from ..models import RateLimitAlgorithm, RateLimitConfig

#: Sentinel for "this key was absent from the bucket state".
_MISSING = object()


def _snapshot(state: Dict[str, Any], keys: tuple) -> Dict[str, Any]:
    """Capture ``keys`` (including their absence) for an exact rollback."""
    return {key: state.get(key, _MISSING) for key in keys}


def _restore(state: Dict[str, Any], snapshot: Dict[str, Any]) -> None:
    """Put a :func:`_snapshot` back, removing keys that were absent."""
    for key, value in snapshot.items():
        if value is _MISSING:
            state.pop(key, None)
        else:
            state[key] = value


def _quota_clock(state: Dict[str, Any], unix_now: float) -> float:
    """Clock for shared quota windows, never behind the bucket's high-water mark.

    ``last_update`` is kept monotonic by every storage backend. A worker whose
    wall clock lags that stamp must not rewrite a quota deadline to its own
    ``now + window``: that shortens the shared window and lets a later worker
    reset an exhausted quota early. Use the greatest known clock instead.
    """
    try:
        last_update = float(state.get("last_update", unix_now))
    except (TypeError, ValueError):
        return unix_now
    return max(unix_now, last_update)


def fixed_window(
    state: Dict[str, Any],
    config: RateLimitConfig,
    cost: int,
    unix_now: float,
) -> tuple[bool, int, float]:
    """Evaluate a fixed-window bucket."""
    window_start = state.get("window_start", unix_now)
    request_count = state.get("request_count", 0)

    if unix_now >= window_start + config.window_seconds:
        window_start = unix_now
        request_count = 0

    if request_count + cost <= config.effective_limit:
        request_count += cost
        allowed = True
    else:
        allowed = False

    state["window_start"] = window_start
    state["request_count"] = request_count
    remaining = max(0, config.effective_limit - request_count)
    reset_after = (window_start + config.window_seconds) - unix_now
    return allowed, remaining, reset_after


def sliding_window(
    state: Dict[str, Any],
    config: RateLimitConfig,
    cost: int,
    unix_now: float,
) -> tuple[bool, int, float]:
    """Evaluate a sliding-window bucket.

    Expired timestamps are a *prefix* of the list in the normal case: entries
    are appended in clock order and only expire from the front. Re-testing
    every live timestamp on each request (a full list comprehension) made
    this O(window occupancy) in Python -- a busy user at the 12.5k limit paid
    thousands of comparisons per request. Scan just the expired prefix and
    drop it with one C-level slice instead.

    The scan stops at the first live timestamp, so a live entry is never
    dropped even if the wall clock moved backwards and left the list slightly
    out of order; in that pathological case a stale entry may be retained,
    which over-counts the window (stricter, never looser).
    """
    cutoff = unix_now - config.window_seconds
    timestamps = state.get("timestamps", [])
    drop = 0
    for ts in timestamps:
        if ts > cutoff:
            break
        drop += 1
    if drop:
        timestamps = timestamps[drop:]

    if len(timestamps) + cost <= config.effective_limit:
        for _ in range(cost):
            timestamps.append(unix_now)
        allowed = True
    else:
        allowed = False

    state["timestamps"] = timestamps
    remaining = max(0, config.effective_limit - len(timestamps))
    reset_after = timestamps[0] - cutoff if timestamps else config.window_seconds
    return allowed, remaining, reset_after


def leaky_bucket(
    state: Dict[str, Any],
    config: RateLimitConfig,
    cost: int,
    unix_now: float,
) -> tuple[bool, int, float]:
    """Evaluate a leaky-bucket bucket."""
    water_level = state.get("water_level", 0.0)
    last_leak = state.get("last_leak", unix_now)
    leak_rate = config.requests / config.window_seconds
    elapsed = unix_now - last_leak

    water_level = max(0.0, water_level - (elapsed * leak_rate))

    if water_level + cost <= config.effective_limit:
        water_level += cost
        allowed = True
    else:
        allowed = False

    state["water_level"] = water_level
    state["last_leak"] = unix_now
    remaining = max(0, int(config.effective_limit - water_level))
    reset_after = (
        (water_level + cost - config.effective_limit) / leak_rate
        if not allowed
        else 0.0
    )
    return allowed, remaining, reset_after


def check_hourly_limit(
    state: Dict[str, Any],
    config: RateLimitConfig,
    cost: int,
    unix_now: float,
) -> tuple[bool, int, float]:
    """Check a bucket's hourly limit."""
    if not config.hourly_limit:
        return True, 0, 0.0
    effective_now = _quota_clock(state, unix_now)
    hourly_reset = state.get("hourly_reset", effective_now + 3600)
    hourly_count = state.get("hourly_count", 0)
    if effective_now >= hourly_reset:
        hourly_reset = effective_now + 3600
        hourly_count = 0
    if hourly_count + cost <= config.hourly_limit:
        hourly_count += cost
        allowed = True
    else:
        allowed = False
    state["hourly_reset"] = hourly_reset
    state["hourly_count"] = hourly_count
    remaining = max(0, config.hourly_limit - hourly_count)
    reset_after = max(0.0, hourly_reset - unix_now)
    return allowed, remaining, reset_after


def check_daily_limit(
    state: Dict[str, Any],
    config: RateLimitConfig,
    cost: int,
    unix_now: float,
) -> tuple[bool, int, float]:
    """Check a bucket's daily limit."""
    if not config.daily_limit:
        return True, 0, 0.0
    effective_now = _quota_clock(state, unix_now)
    daily_reset = state.get("daily_reset", effective_now + 86400)
    daily_count = state.get("daily_count", 0)
    if effective_now >= daily_reset:
        daily_reset = effective_now + 86400
        daily_count = 0
    if daily_count + cost <= config.daily_limit:
        daily_count += cost
        allowed = True
    else:
        allowed = False
    state["daily_reset"] = daily_reset
    state["daily_count"] = daily_count
    remaining = max(0, config.daily_limit - daily_count)
    reset_after = max(0.0, daily_reset - unix_now)
    return allowed, remaining, reset_after


def apply_secondary_limits(
    state: Dict[str, Any],
    config: RateLimitConfig,
    cost: int,
    unix_now: float,
) -> Optional[float]:
    """Apply hourly/daily limits to a token bucket under the storage lock.

    Returns the reset-after value when a secondary limit denies the request,
    or ``None`` when the request is still allowed. On denial the already
    consumed primary token is rolled back so a near-cap request does not burn
    quota without succeeding -- and so is any quota counter the check itself
    advanced (an hourly slot consumed before the daily limit denied).
    """
    quota_before = _snapshot(
        state, ("hourly_reset", "hourly_count", "daily_reset", "daily_count")
    )
    secondary_reset_after: Optional[float] = None

    if config.hourly_limit:
        hourly_allowed, _, hourly_reset = check_hourly_limit(
            state, config, cost, unix_now
        )
        if not hourly_allowed:
            secondary_reset_after = hourly_reset

    if secondary_reset_after is None and config.daily_limit:
        daily_allowed, _, daily_reset = check_daily_limit(state, config, cost, unix_now)
        if not daily_allowed:
            secondary_reset_after = daily_reset

    if secondary_reset_after is not None:
        tokens = float(state.get("tokens", 0.0))
        state["tokens"] = min(float(config.effective_limit), tokens + cost)
        _restore(state, quota_before)

    return secondary_reset_after


def apply_legacy_check(
    state: Dict[str, Any],
    config: RateLimitConfig,
    cost: int,
    unix_now: float,
) -> tuple[bool, int, float]:
    """Apply a non-token-bucket algorithm plus its secondary limits.

    The primary and secondary decisions are applied as one unit: a request
    denied by an hourly/daily quota must not leave the primary window (or the
    other quota counter) advanced. The previous order spent a primary slot
    first and only then consulted the quota, with no rollback for the
    non-token-bucket algorithms, so a quota-denied retry still shortened the
    client's next minute.
    """
    timestamps_before: Any = (
        state.get("timestamps", _MISSING)
        if config.algorithm == RateLimitAlgorithm.SLIDING_WINDOW
        else _MISSING
    )
    timestamps_before_len = (
        len(timestamps_before) if isinstance(timestamps_before, list) else 0
    )
    primary_before = _snapshot(
        state, ("window_start", "request_count", "water_level", "last_leak")
    )
    if config.algorithm == RateLimitAlgorithm.FIXED_WINDOW:
        allowed, remaining, reset_after = fixed_window(state, config, cost, unix_now)
    elif config.algorithm == RateLimitAlgorithm.LEAKY_BUCKET:
        allowed, remaining, reset_after = leaky_bucket(state, config, cost, unix_now)
    else:
        allowed, remaining, reset_after = sliding_window(state, config, cost, unix_now)

    primary_allowed = allowed
    if allowed and (config.hourly_limit or config.daily_limit):
        quota_before = _snapshot(
            state, ("hourly_reset", "hourly_count", "daily_reset", "daily_count")
        )
        if config.hourly_limit:
            hourly_allowed, _, hourly_reset = check_hourly_limit(
                state, config, cost, unix_now
            )
            if not hourly_allowed:
                allowed = False
                reset_after = hourly_reset
        if allowed and config.daily_limit:
            daily_allowed, _, daily_reset = check_daily_limit(
                state, config, cost, unix_now
            )
            if not daily_allowed:
                allowed = False
                reset_after = daily_reset
        if not allowed:
            _restore(state, quota_before)
            if primary_allowed:
                _restore(state, primary_before)
                if timestamps_before is _MISSING:
                    state.pop("timestamps", None)
                else:
                    # The sliding window either appended in place or installed
                    # a trimmed copy; a slice restores both cases exactly and
                    # only runs on the (rare) quota-denied path.
                    state["timestamps"] = timestamps_before[:timestamps_before_len]

    return allowed, remaining, reset_after
