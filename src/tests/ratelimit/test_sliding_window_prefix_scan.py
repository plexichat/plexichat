"""Sliding-window prefix scan: correctness and bounded work.

The sliding-window evaluator used to re-test every stored timestamp on every
request (``[ts for ts in timestamps if ts > cutoff]``), so a busy principal
paid O(window occupancy) Python comparisons per request. Expired timestamps
form a prefix of the list in the normal (clock-ordered) case, so the
evaluator now scans only that prefix and drops it with one slice.

These tests pin the two properties that make the change safe:

* for clock-ordered state the outcome is byte-for-byte the old semantics;
* the number of timestamp comparisons is bounded by the expired prefix, not
  the size of the live window;
* if the clock moves backwards and leaves an out-of-order entry, the scan
  may retain a stale timestamp (over-counting the window) but must never
  drop a live one -- i.e. it can only be stricter, never looser.
"""

import random

from src.core.ratelimit.manager.algorithms import sliding_window
from src.core.ratelimit.models import RateLimitAlgorithm, RateLimitConfig


def _config(requests=50, window_seconds=10.0, burst=5):
    return RateLimitConfig(
        requests=requests,
        window_seconds=window_seconds,
        burst=burst,
        algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
    )


def _reference(state, config, cost, unix_now):
    """The pre-optimization full-filter implementation."""
    cutoff = unix_now - config.window_seconds
    timestamps = state.get("timestamps", [])
    timestamps = [ts for ts in timestamps if ts > cutoff]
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


class TestPrefixScanMatchesFullFilter:
    """Clock-ordered state must produce exactly the old outcome."""

    def test_random_ordered_windows_match_reference(self):
        rng = random.Random(20261207)
        config = _config()
        for _ in range(2000):
            unix_now = 10_000.0 + rng.random() * 100
            size = rng.randrange(0, 40)
            timestamps = sorted(unix_now - rng.random() * 15 for _ in range(size))
            cost = rng.choice([0, 1, 1, 1, 2, 3])

            expected = _reference(
                {"timestamps": list(timestamps)}, config, cost, unix_now
            )
            actual = sliding_window(
                {"timestamps": list(timestamps)}, config, cost, unix_now
            )
            assert actual == expected

    def test_expired_prefix_is_dropped_and_live_entries_kept(self):
        config = _config(requests=5, window_seconds=10.0, burst=0)
        unix_now = 1_000.0
        timestamps = [unix_now - 20.0, unix_now - 15.0, unix_now - 11.0]
        timestamps += [unix_now - 9.0, unix_now - 5.0, unix_now - 1.0]

        allowed, remaining, reset_after = sliding_window(
            {"timestamps": list(timestamps)}, config, 1, unix_now
        )

        assert allowed
        assert remaining == 5 - 4
        assert reset_after == (unix_now - 9.0) - (unix_now - 10.0)


class _CountingFloat(float):
    """Float that records how many times it is compared against a cutoff."""

    comparisons = 0

    def __gt__(self, other):
        type(self).comparisons += 1
        return float.__gt__(self, other)


class TestPrefixScanWorkIsBounded:
    """The scan must not touch the live window."""

    def test_only_expired_prefix_is_compared(self):
        config = _config(requests=10_000, window_seconds=60.0, burst=0)
        unix_now = 1_000_000.0
        expired = [
            _CountingFloat(unix_now - 70.0),
            _CountingFloat(unix_now - 65.0),
            _CountingFloat(unix_now - 61.0),
        ]
        live = [_CountingFloat(unix_now - 59.0 + i * 0.001) for i in range(5000)]

        _CountingFloat.comparisons = 0
        state = {"timestamps": expired + live}
        allowed, remaining, _ = sliding_window(state, config, 1, unix_now)

        assert allowed
        assert remaining == 10_000 - 5001
        # 3 expired comparisons + 1 on the first live entry, never 5003.
        assert _CountingFloat.comparisons <= 4
        assert len(state["timestamps"]) == 5001


class TestPrefixScanNeverDropsLiveEntries:
    """Out-of-order timestamps (clock moved backwards) may only over-count."""

    def test_stale_tail_is_retained_not_a_live_entry(self):
        config = _config(requests=100, window_seconds=10.0, burst=0)
        unix_now = 5_000.0
        # A lagging worker appended an already-expired timestamp at the tail.
        timestamps = [unix_now - 5.0, unix_now - 4.0, unix_now - 1.0, unix_now - 30.0]

        allowed, remaining, _ = sliding_window(
            {"timestamps": list(timestamps)}, config, 1, unix_now
        )

        # The stale tail may be kept (stricter) but every live entry stays.
        assert allowed
        assert remaining <= 100 - 4
        state_after = {"timestamps": list(timestamps)}
        sliding_window(state_after, config, 1, unix_now)
        for live_ts in (unix_now - 5.0, unix_now - 4.0, unix_now - 1.0):
            assert live_ts in state_after["timestamps"]

    def test_never_allows_more_than_reference(self):
        rng = random.Random(99)
        config = _config(requests=5, window_seconds=10.0, burst=0)
        for _ in range(500):
            unix_now = 1_000.0 + rng.random()
            timestamps = sorted(
                unix_now - rng.random() * 20 for _ in range(rng.randrange(0, 8))
            )
            if timestamps:
                timestamps.append(timestamps[0] - rng.random() * 5)

            old = _reference({"timestamps": list(timestamps)}, config, 1, unix_now)
            new = sliding_window({"timestamps": list(timestamps)}, config, 1, unix_now)

            # Conservative direction: the optimized scan may only retain
            # extra stale entries, so it can deny where the old one allowed.
            assert new[1] <= old[1]
            assert not (new[0] and not old[0])
