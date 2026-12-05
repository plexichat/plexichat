"""``_coerce_poll_ids`` must de-duplicate poll ids in linear time.

The message-list/search serializer rebuilds the poll-id list on every page
and hands it to ``get_results_bulk``.  Before this fix the de-duplication in
``_coerce_poll_ids`` used ``poll_id not in parsed``, where ``parsed`` grew by
one entry per distinct id: a page with N distinct poll ids paid O(N^2)
equality comparisons before any batched lookup ran.  A parallel membership
set keeps that step O(1) while ``parsed`` still defines the exact first-seen
order (and the observable validation behaviour) the callers rely on.
"""

import time

import pytest

from src.core.polls.manager.reading import _coerce_poll_ids

pytestmark = pytest.mark.unit


def test_dedup_preserves_first_seen_order():
    assert _coerce_poll_ids([5, 3, 5, 7, 3, 9]) == [5, 3, 7, 9]
    assert _coerce_poll_ids([5, 5, 5]) == [5]
    assert _coerce_poll_ids([]) == []


def test_validation_semantics_unchanged():
    with pytest.raises(ValueError):
        _coerce_poll_ids([1, True])
    with pytest.raises(ValueError):
        _coerce_poll_ids([1, 2.5])
    with pytest.raises(ValueError):
        _coerce_poll_ids([1, 0])
    with pytest.raises(ValueError):
        _coerce_poll_ids("123")


def test_poll_id_dedup_scales_linearly_at_10k():
    ids = list(range(1, 10_001))
    start = time.perf_counter()
    parsed = _coerce_poll_ids(ids)
    elapsed = time.perf_counter() - start
    assert parsed == ids
    print(f"\nPOLL_DEDUP_10K_ELAPSED={elapsed:.4f}s")
    # Linear de-dup is a few milliseconds. The old ``not in list`` chain needs
    # ~50M comparisons and is orders of magnitude slower.
    assert elapsed < 0.5
