"""Rate-limit window boundary semantics.

``test_windows.py`` crosses window/refill boundaries by a comfortable
margin. This module pins the edges themselves, where off-by-one and
floating-point mistakes live:

* a request arriving at exactly the expiry instant is evaluated in the
  *new* window -- windows are half-open, ``[start, start + window)``;
* fractional token refill accumulates across many tiny requests instead
  of being rounded away: a hundred 1% steps must add up to one token;
* concurrent requests landing exactly on the refill boundary must not
  over-admit (the per-key lock serialises them, so one token buys
  exactly one request);
* a backwards wall-clock step must not reopen an exhausted window.

Time is driven by the deterministic ``rate_limit_clock`` fixture; there
are no wall-clock sleeps anywhere in this module.
"""

import threading

import pytest

from src.core.ratelimit.manager import RateLimitManager
from src.core.ratelimit.models import RateLimitAlgorithm, RateLimitConfig

pytestmark = [pytest.mark.unit, pytest.mark.ratelimit]


def _manager(storage, config, route: str) -> RateLimitManager:
    return RateLimitManager(
        storage_backend=storage,
        route_configs={route: config},
        enable_global_limit=False,
    )


class TestExactWindowExpiry:
    """The half-open window boundary: expiry instant belongs to the new window."""

    def test_fixed_window_request_at_expiry_opens_new_window(
        self, memory_storage, rate_limit_clock
    ):
        config = RateLimitConfig(
            requests=2,
            window_seconds=10.0,
            burst=0,
            algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        )
        manager = _manager(memory_storage, config, "GET /test")
        start = rate_limit_clock.now

        for _ in range(2):
            assert manager.check_rate_limit(user_id=1, route="GET /test").allowed
        assert not manager.check_rate_limit(user_id=1, route="GET /test").allowed

        # One microsecond before expiry the window is still exhausted.
        rate_limit_clock.now = start + config.window_seconds - 1e-6
        assert not manager.check_rate_limit(user_id=1, route="GET /test").allowed

        # Exactly at expiry the old window is closed (>= boundary) and the
        # full allowance is available again, minus this request.
        rate_limit_clock.now = start + config.window_seconds
        result = manager.check_rate_limit(user_id=1, route="GET /test")
        assert result.allowed
        assert result.remaining == config.effective_limit - 1

    def test_sliding_window_request_at_expiry_releases_oldest(
        self, memory_storage, rate_limit_clock
    ):
        config = RateLimitConfig(
            requests=2,
            window_seconds=10.0,
            burst=0,
            algorithm=RateLimitAlgorithm.SLIDING_WINDOW,
        )
        manager = _manager(memory_storage, config, "GET /test")
        start = rate_limit_clock.now

        for _ in range(2):
            assert manager.check_rate_limit(user_id=1, route="GET /test").allowed
        assert not manager.check_rate_limit(user_id=1, route="GET /test").allowed

        # A timestamp exactly at the cutoff is expired (strict ``>`` keeps
        # live entries), so the oldest slot is free at the exact boundary.
        rate_limit_clock.now = start + config.window_seconds
        assert manager.check_rate_limit(user_id=1, route="GET /test").allowed


class TestFractionalRefill:
    """Sub-token refills must be banked, never rounded away."""

    def test_fractional_tokens_accumulate_across_many_tiny_requests(
        self, memory_storage, rate_limit_clock
    ):
        key = "tb:fractional"
        capacity = 1
        refill_rate = 1.0  # one token per second

        assert memory_storage.eval_token_bucket(
            key, capacity=capacity, refill_rate=refill_rate, cost=1
        )[0]

        # Ninety-nine denied requests, each 1% of a second apart. Every
        # denial must still leave its fraction in the bucket.
        for _ in range(99):
            rate_limit_clock.advance(0.01)
            allowed, _, _ = memory_storage.eval_token_bucket(
                key, capacity=capacity, refill_rate=refill_rate, cost=1
            )
            assert allowed is False

        state = memory_storage.get_bucket(key)
        assert state is not None
        assert state["tokens"] == pytest.approx(0.99, abs=1e-9)

        # One more small step crosses the token threshold and admits exactly
        # one. The extra 1ms absorbs float round-off from the clock starting at
        # the real monotonic value (a literal 0.01 can land a few ulps short).
        rate_limit_clock.advance(0.011)
        allowed, remaining, reset_after = memory_storage.eval_token_bucket(
            key, capacity=capacity, refill_rate=refill_rate, cost=1
        )
        assert allowed is True
        assert remaining == 0
        assert reset_after == 0.0

        # ... and it is spent only once.
        assert not memory_storage.eval_token_bucket(
            key, capacity=capacity, refill_rate=refill_rate, cost=1
        )[0]


class TestConcurrentBoundary:
    """No over-admission when every worker arrives on the boundary at once."""

    def test_parallel_requests_on_refill_boundary_admit_exactly_one(
        self, memory_storage, rate_limit_clock
    ):
        key = "tb:race"
        capacity = 3
        refill_rate = 1.0

        def spend():
            return memory_storage.eval_token_bucket(
                key, capacity=capacity, refill_rate=refill_rate, cost=1
            )[0]

        for _ in range(capacity):
            assert spend() is True
        assert spend() is False

        def hammer() -> int:
            n = 16
            barrier = threading.Barrier(n)
            outcomes = [None] * n

            def worker(idx: int) -> None:
                barrier.wait(timeout=10)
                outcomes[idx] = spend()

            threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=30)
            assert all(not thread.is_alive() for thread in threads)
            assert all(outcome is not None for outcome in outcomes)
            return sum(1 for outcome in outcomes if outcome)

        # Frozen clock, empty bucket: nobody may win.
        assert hammer() == 0

        # Exactly one token's worth of time: exactly one of the sixteen
        # concurrent spenders may win.
        rate_limit_clock.advance(1.0 / refill_rate)
        assert hammer() == 1

        state = memory_storage.get_bucket(key)
        assert state is not None
        assert state["tokens"] == pytest.approx(0.0)


class TestBackwardsClock:
    """A rewound wall clock must never hand capacity back."""

    def test_fixed_window_rewind_does_not_reopen_exhausted_window(
        self, memory_storage, rate_limit_clock
    ):
        config = RateLimitConfig(
            requests=2,
            window_seconds=10.0,
            burst=0,
            algorithm=RateLimitAlgorithm.FIXED_WINDOW,
        )
        manager = _manager(memory_storage, config, "GET /test")
        start = rate_limit_clock.now

        for _ in range(2):
            assert manager.check_rate_limit(user_id=1, route="GET /test").allowed
        assert not manager.check_rate_limit(user_id=1, route="GET /test").allowed

        # A lagging worker's clock: the window must stay closed and the
        # advertised reset must be measured from the real window start.
        rate_limit_clock.now = start - 5.0
        rewound = manager.check_rate_limit(user_id=1, route="GET /test")
        assert not rewound.allowed
        assert rewound.retry_after == pytest.approx(config.window_seconds + 5.0)

        # Once the clock is restored and the original window really expires,
        # the request is admitted -- no earlier, no later.
        rate_limit_clock.now = start + config.window_seconds
        assert manager.check_rate_limit(user_id=1, route="GET /test").allowed
