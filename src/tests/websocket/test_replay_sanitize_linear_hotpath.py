"""Scaling regression for gateway replay-buffer hydration sanitization.

``Session._sanitize_with_sizes`` bounds a hydrated replay buffer by count and
by total serialized bytes.  Its eviction loop removed the oldest entry with
``kept.pop(0)`` / ``sizes.pop(0)`` on a plain list, so every eviction shifted
all remaining entries one slot left.  With a wide buffer the whole sanitize
pass became O(n^2) in the number of events: a single cross-worker hydration of
a large replay window paid for n^2 pointer moves before any frame was replayed.

The regression feeds 2n events with a count bound of n at n=10k, so the old
loop performs n front pops from an n-length list.  ``payload_size`` is stubbed
to a constant so the measurement isolates the data-structure cost: the size
measurement is O(n) in both versions and would otherwise mask the difference.
A deque-based eviction keeps exact FIFO order and stays linear.
"""

import gc
import time

import src.api.websocket.session as smod
from src.api.websocket.session import Session

# Importing ``src.api.websocket.session`` wires the real ``src.api`` package
# onto its parent as the ``src.api`` attribute (in addition to sys.modules).
# The attribute used to be dropped here so that ``sys.modules``-based doubles
# would win, but that pop runs at collection time for every worker and left the
# package without its ``api`` attribute for the whole session, so any later
# ``monkeypatch.setattr("src.api.<name>", ...)`` failed with "module 'src' has
# no attribute 'api'".  Tests that need a double install it on the module
# object they exercise; the attribute is left alone.

N = 10_000
# With size measurement stubbed, the shifting loop takes well over 100ms at
# n=10k on this host while the deque replacement is sub-millisecond.  A 50ms
# budget leaves a wide margin on both sides.
# Observed 0.053-0.058s for the linear deque path on shared runners (the
# 20k-frame Python loop plus sort dominates), so raise the ceiling to 0.2s:
# it still rejects gross regressions without failing on normal host noise.
BUDGET_S = 0.2


def test_hydration_sanitize_is_linear_not_quadratic(monkeypatch):
    monkeypatch.setattr(smod, "payload_size", lambda _event: 1)
    events = [{"s": i, "d": {"body": ""}} for i in range(2 * N)]

    # CPU time on this thread: measure the eviction loop's own cost, not
    # xdist preemption or CPU burned by sibling background threads in the
    # same pytest worker process. Pause the cyclic GC around the measurement:
    # this worker has loaded thousands of test modules by the time it runs
    # here, and a full collection triggered by the 20k temporary dicts can
    # add seconds of CPU time that has nothing to do with the eviction loop.
    gc_was_enabled = gc.isenabled()
    gc.disable()
    try:
        start = time.thread_time()
        kept = Session.sanitize_replay_events(events, N)
        elapsed = time.thread_time() - start
    finally:
        if gc_was_enabled:
            gc.enable()

    # Non-vacuity + order contract: the newest N events must survive, in their
    # original left-to-right order.  An early bail-out cannot pass by accident.
    assert [event["s"] for event in kept] == list(range(N, 2 * N))

    assert elapsed < BUDGET_S, (
        f"sanitize_replay_events processed {N} evictions in {elapsed:.3f}s "
        f"(expected < {BUDGET_S}s; list.pop(0) shifting is O(n^2))"
    )
