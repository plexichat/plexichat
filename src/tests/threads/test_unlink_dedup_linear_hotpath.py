"""unlink_deleted_message must dedup affected thread ids in linear time.

Before this fix the per-link de-duplication used ``tid not in a_list`` where
``a_list`` grew by one entry per distinct thread. For a message linked into
many threads that is O(n^2) equality comparisons. An O(1) membership set keeps
only the (order-preserving) list the rest of the routine already consumes.
"""

import time

import pytest

from src.core.threads.manager import ThreadManager

pytestmark = pytest.mark.unit


class _FakeDB:
    def __init__(self, links):
        self.links = links
        self.executed = []

    def fetch_all(self, sql, params=()):
        return self.links

    def fetch_one(self, sql, params=()):
        return None

    def execute(self, sql, params=()):
        self.executed.append((sql, params))


N = 10_000
# 4x the links must not cost more than ~10x the time: set-based dedup is linear
# (about 4x, measured ~5x here) while the old ``not in list`` chain is quadratic
# and costs about 16x. The gap between 10x and 16x is the signal.
MAX_RATIO = 10.0
REPEATS = 3


def _run(n, duplicate_every=None):
    links = []
    for i in range(n):
        tid = (i + 1) * 10
        if duplicate_every:
            tid = (i // duplicate_every + 1) * 10
        links.append({"id": i + 1, "thread_id": tid})
    db = _FakeDB(links)
    mgr = ThreadManager(db)
    # CPU time, not wall clock: this is a pure in-process dedup benchmark, so
    # preemption by the other xdist workers is not part of what it measures.
    start = time.process_time()
    removed = mgr.unlink_deleted_message(999)
    elapsed = time.process_time() - start
    return removed, elapsed, db


def test_distinct_thread_ids_are_all_recounted_once():
    # Correctness anchor: every distinct thread gets exactly one pair of
    # recount updates, and the removed-link count still counts every link.
    removed, _elapsed, db = _run(50, duplicate_every=10)
    assert removed == 50
    recount_updates = [p for sql, p in db.executed if "message_count = MAX" in sql]
    assert [p[0] for p in recount_updates] == [10, 20, 30, 40, 50]


def _cost(n: int) -> float:
    """Best-of-three CPU cost, so one GC pause cannot decide the verdict."""
    best = float("inf")
    for _ in range(REPEATS):
        start = time.process_time()
        _run(n)
        best = min(best, time.process_time() - start)
    return best


def test_unlink_dedup_scales_linearly_at_10k():
    # Non-vacuity: every link must be counted as removed, so an early bail-out
    # cannot pass this test by accident.
    removed, _elapsed, _db = _run(N)
    assert removed == N

    small = _cost(N)
    large = _cost(4 * N)
    ratio = large / max(small, 1e-6)
    print(f"\nUNLINK_10K={small:.4f}s UNLINK_40K={large:.4f}s ratio={ratio:.1f}x")
    # A ratio, not an absolute budget. ``process_time`` counts every thread in
    # the process, so in the single-process shuffled run the background workers
    # left behind by earlier files add their CPU to this measurement: the same
    # linear dedup that takes ~0.05s alone measured 0.74s and failed a 0.5s
    # ceiling. Both sizes now carry the same ambient noise, and the quadratic
    # ``not in list`` chain (16x for 4x the links) still cannot pass.
    assert ratio < MAX_RATIO, (
        f"unlink dedup scaled {ratio:.1f}x for 4x the links "
        f"({small:.4f}s -> {large:.4f}s); list membership is O(n^2)"
    )
