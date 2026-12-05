"""Regression: the SWR bookkeeping registry must be bounded on the write path.

``_swr_meta`` is keyed by the same request-derived cache key as the L1 tier,
which is hard-capped in ``base.mem_cache_set``. Its entries used to be removed
only by a later read of that exact key (or by an invalidation), so a write-only
flood of distinct keys grew the secondary dict without bound even after the L1
value had been evicted. The cap must hold on every store.
"""

import pytest

from src.core.database.cache import base, decorators
from src.core.database.cache.base import _mem_cache
from src.core.database.cache.decorators import (
    reset_cache_stats_internal,
    reset_flight_state_internal,
)


@pytest.fixture(autouse=True)
def _isolate():
    def _clear():
        _mem_cache.clear()
        base._mem_cache_sizes.clear()
        base._mem_cache_total_bytes = 0
        reset_cache_stats_internal()
        reset_flight_state_internal()

    _clear()
    yield
    _clear()


@pytest.fixture
def offline(monkeypatch):
    monkeypatch.setattr(decorators, "get_client", lambda: None)
    monkeypatch.setattr(decorators, "is_available", lambda: False)


def test_swr_meta_is_capped_on_write_only_flood(offline, monkeypatch):
    # Shrink the cap so the regression is exercised without a 2k-entry flood
    # while keeping the production constant intact elsewhere.
    monkeypatch.setattr(decorators, "_SWR_META_MAX_ENTRIES", 8)

    @decorators.cached(
        ttl=60,
        l1_ttl=30,
        stale_ttl=5,
        prefix="swr_meta_bound_probe",
        stale_while_revalidate=True,
    )
    def load(key):
        return key

    for i in range(200):
        assert load(i) == i

    assert len(decorators._swr_meta) <= 8, (
        "SWR bookkeeping grew past its cap on a write-only flood: "
        f"{len(decorators._swr_meta)} entries"
    )
    # The most recently written keys are the ones kept.
    assert len(decorators._swr_meta) > 0
