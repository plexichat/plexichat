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

import time

import src
import src.api.websocket.session as smod
from src.api.websocket.session import Session

# Importing ``src.api.websocket.session`` wires the real ``src.api`` package
# onto its parent as the ``src.api`` attribute (in addition to sys.modules).
# A later ``import src.api as api`` then resolves through that parent
# attribute rather than sys.modules, so a test that swaps
# ``sys.modules["src.api"]`` for a double still receives the *real* module
# (see the recent-chat read-gate batching tests, which fail closed on the real
# servers graph).  Pytest imports every collected test module before any test
# runs, so this needs to happen at import time: drop the attribute the import
# added so sys.modules-based patching keeps working in a combined run.
src.__dict__.pop("api", None)

N = 10_000
# With size measurement stubbed, the shifting loop takes well over 100ms at
# n=10k on this host while the deque replacement is sub-millisecond.  A 50ms
# budget leaves a wide margin on both sides.
BUDGET_S = 0.05


def test_hydration_sanitize_is_linear_not_quadratic(monkeypatch):
    monkeypatch.setattr(smod, "payload_size", lambda _event: 1)
    events = [{"s": i, "d": {"body": ""}} for i in range(2 * N)]

    start = time.perf_counter()
    kept = Session.sanitize_replay_events(events, N)
    elapsed = time.perf_counter() - start

    # Non-vacuity + order contract: the newest N events must survive, in their
    # original left-to-right order.  An early bail-out cannot pass by accident.
    assert [event["s"] for event in kept] == list(range(N, 2 * N))

    assert elapsed < BUDGET_S, (
        f"sanitize_replay_events processed {N} evictions in {elapsed:.3f}s "
        f"(expected < {BUDGET_S}s; list.pop(0) shifting is O(n^2))"
    )
