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


def test_unlink_dedup_scales_linearly_at_10k():
    removed, elapsed, db = _run(10_000)
    assert removed == 10_000
    print(f"\nUNLINK_10K_ELAPSED={elapsed:.4f}s")
    # Linear dedup is a few milliseconds. The old ``not in list`` chain needs
    # ~50M comparisons and is orders of magnitude slower.
    assert elapsed < 0.5
