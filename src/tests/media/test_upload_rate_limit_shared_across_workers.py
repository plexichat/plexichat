"""Upload budgets must be shared across workers, not multiplied by them.

``_RateLimitMixin`` keys its upload / thumbnail counters with ``_rl_prefix``.
That prefix used to be a random UUID generated per ``MediaManager`` instance,
so in a multi-worker or multi-node deployment every worker counted into its own
bucket and a user effectively got ``configured_limit * worker_count`` uploads.
The limiter storage is deliberately shared (Valkey, or the database) whenever
more than one worker runs, so the prefix has to be identical in every process.

These tests pin the stable namespace and drive two independent "workers"
against one shared counter store: the second worker must observe the budget the
first one already spent.

Run with: pytest src/tests/media/test_upload_rate_limit_shared_across_workers.py -q -n 0
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from src.core.media import _rate_limit as rl
from src.core.media.exceptions import MediaError
from src.core.media.manager import MediaManager


class _SharedCounterStore:
    """In-memory stand-in for the shared limiter's atomic counter store."""

    def __init__(self):
        self.counts = {}

    def increment_custom_usage(self, key, field, amount, ttl=None):
        self.counts[key] = self.counts.get(key, 0) + int(amount)
        return self.counts[key]


class _Worker(rl._RateLimitMixin):
    """Minimal host for the rate-limit mixin (no DB / storage needed)."""

    def __init__(self, config):
        self._config = config
        self._get_timestamp = lambda: 1_700_000_000_000

    def _ensure_ratelimit_setup(self):
        return None


_CONFIG = {
    "rate_limit": {
        "enabled": True,
        "uploads_per_minute": 2,
        "uploads_per_hour": 100,
        "max_total_size_per_day": 10 * 1024 * 1024,
    }
}


def test_manager_uses_a_process_independent_prefix():
    """Every worker resolves the same non-empty namespace."""
    assert rl.MEDIA_RATE_LIMIT_PREFIX == "media"
    assert MediaManager._rl_prefix == rl.MEDIA_RATE_LIMIT_PREFIX


def test_upload_budget_is_shared_between_workers():
    """A budget spent by one worker is gone for a sibling worker."""
    store = _SharedCounterStore()
    worker_a = _Worker(dict(_CONFIG))
    worker_b = _Worker(dict(_CONFIG))

    with patch.object(rl.ratelimit, "get_manager", return_value=store):
        worker_a._update_rate_limit(7, 10)
        worker_a._update_rate_limit(7, 10)
        # worker_b never recorded an upload itself, but the shared counter is
        # already at the configured per-minute cap.
        with pytest.raises(MediaError, match="Upload rate limit exceeded"):
            worker_b._check_rate_limit(7, 10)


def test_thumbnail_budget_is_shared_between_workers():
    """The thumbnail cap uses the same shared namespace."""
    store = _SharedCounterStore()
    config = {"image_processing": {"max_thumbnail_requests_per_minute": 1}}
    worker_a = _Worker(config)
    worker_b = _Worker(config)

    with patch.object(rl.ratelimit, "get_manager", return_value=store):
        worker_a._update_thumbnail_rate_limit(11)
        with pytest.raises(MediaError, match="Thumbnail rate limit exceeded"):
            worker_b._check_thumbnail_rate_limit(11)
