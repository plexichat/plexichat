"""Rollback of quota-denied requests.

A request denied by an hourly/daily quota must leave the primary window (and
any quota counter another limit already advanced) exactly as it found it.
The legacy algorithms used to spend the primary slot first and consult the
quota afterwards with no rollback, and the token-bucket secondary callback
refunded the token but kept an hourly slot consumed before the daily limit
denied.
"""

from src.core.ratelimit.manager.algorithms import (
    apply_legacy_check,
    apply_secondary_limits,
)
from src.core.ratelimit.models import RateLimitAlgorithm, RateLimitConfig

NOW = 100_000.0


class TestLegacyPrimaryRollback:
    """Fixed/sliding windows must not advance when the quota denies."""

    def _config(self, algorithm):
        return RateLimitConfig(
            requests=3,
            window_seconds=60.0,
            burst=0,
            algorithm=algorithm,
            hourly_limit=10,
        )

    def test_fixed_window_is_restored(self):
        state = {
            "window_start": NOW,
            "request_count": 2,
            "hourly_reset": NOW + 3600,
            "hourly_count": 10,
        }
        allowed, _, _ = apply_legacy_check(
            state, self._config(RateLimitAlgorithm.FIXED_WINDOW), 1, NOW
        )
        assert allowed is False
        assert state["request_count"] == 2
        assert state["hourly_count"] == 10

    def test_sliding_window_is_restored(self):
        state = {
            "timestamps": [NOW, NOW + 1.0],
            "hourly_reset": NOW + 3600,
            "hourly_count": 10,
        }
        allowed, _, _ = apply_legacy_check(
            state, self._config(RateLimitAlgorithm.SLIDING_WINDOW), 1, NOW + 2.0
        )
        assert allowed is False
        assert state["timestamps"] == [NOW, NOW + 1.0]
        assert state["hourly_count"] == 10

    def test_allowed_request_still_commits_both(self):
        state = {
            "window_start": NOW,
            "request_count": 0,
            "hourly_reset": NOW + 3600,
            "hourly_count": 0,
        }
        allowed, remaining, _ = apply_legacy_check(
            state, self._config(RateLimitAlgorithm.FIXED_WINDOW), 1, NOW
        )
        assert allowed is True
        assert remaining == 2
        assert state["request_count"] == 1
        assert state["hourly_count"] == 1


class TestTokenBucketSecondaryRollback:
    """The fused token-bucket callback refunds every counter on denial."""

    def test_hourly_slot_is_rolled_back_when_daily_denies(self):
        state = {
            # The token was already spent by the primary check (4 -> 3).
            "tokens": 3.0,
            "last_update": NOW,
            "hourly_reset": NOW + 3600,
            "hourly_count": 0,
            "daily_reset": NOW + 86400,
            "daily_count": 5,
        }
        config = RateLimitConfig(
            requests=10,
            window_seconds=60.0,
            burst=0,
            algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
            hourly_limit=10,
            daily_limit=5,
        )
        denied = apply_secondary_limits(state, config, 1, NOW)
        assert denied is not None
        # Token refunded, and the hourly slot spent before the daily denial
        # is given back too.
        assert state["tokens"] == 4.0
        assert state["hourly_count"] == 0
        assert state["daily_count"] == 5

    def test_allowed_request_keeps_both_quota_updates(self):
        state = {
            "tokens": 4.0,
            "last_update": NOW,
            "hourly_reset": NOW + 3600,
            "hourly_count": 0,
            "daily_reset": NOW + 86400,
            "daily_count": 0,
        }
        config = RateLimitConfig(
            requests=10,
            window_seconds=60.0,
            burst=0,
            algorithm=RateLimitAlgorithm.TOKEN_BUCKET,
            hourly_limit=10,
            daily_limit=5,
        )
        assert apply_secondary_limits(state, config, 1, NOW) is None
        assert state["tokens"] == 4.0
        assert state["hourly_count"] == 1
        assert state["daily_count"] == 1
