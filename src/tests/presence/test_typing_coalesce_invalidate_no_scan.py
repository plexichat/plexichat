"""PERF: single-key ``TypingWriteCoalescer.invalidate`` must not scan the LRU.

After ``claim()`` was heap-pruned to O(expired), the remaining whole-LRU
scan in this tracker was the forget path: ``stop_typing`` calls
``invalidate(key=(user, channel))`` on every stop, and that built the
doomed list by walking all entries (up to 4096 pairs) while holding the
coalescer lock, so one stop's cost -- and its lock hold against every
concurrent start claim -- scaled with the number of tracked pairs.

A lone ``key`` matches at most one entry, so it now pops that key
directly (O(1), no iteration). ``user_id``/combined/no-arg invalidation
keep the existing scan semantics. Assertions are call counts and
scalars only.

Measured over a full 4096-entry tracker: 2000 absent-key invalidates
1.037s -> 0.0011s; present-key invalidate+reclaim 0.780s -> 0.0133s.
"""

import sys
from collections import OrderedDict

sys.path.insert(0, "/root/code-plexichat/plexichat/src/utils")

from src.core.presence.typing_coalesce import TypingWriteCoalescer


class _CountingOrderedDict(OrderedDict):
    """Count entries visited by iteration (the old per-invalidate cost)."""

    def __init__(self, source):
        super().__init__(source)
        self.iterated = 0

    def __iter__(self):
        for item in super().__iter__():
            self.iterated += 1
            yield item


def _warm_tracker(n=4096):
    clock = [1000.0]
    tracker = TypingWriteCoalescer(
        window_seconds=60.0, max_entries=n, clock=lambda: clock[0]
    )
    for uid in range(n):
        tracker.claim((uid, 1))
        tracker.record((uid, 1), 1, 2)
    return tracker, clock


def test_single_key_invalidate_does_not_scan_the_lru():
    tracker, _clock = _warm_tracker()
    counting = _CountingOrderedDict(tracker._entries)
    tracker._entries = counting

    # Present and absent single-key invalidations: pop only, zero scans.
    assert tracker.invalidate(key=(0, 1)) == 1
    assert tracker.invalidate(key=(0, 1)) == 0
    assert tracker.invalidate(key=(999999, 1)) == 0
    assert tracker.invalidate(key=(4095, 1)) == 1
    assert counting.iterated == 0
    assert tracker.stats()["size"] == 4096 - 2


def test_single_key_invalidate_preserves_stop_start_semantics():
    tracker, _clock = _warm_tracker(n=8)

    # Invalidated pair writes again immediately (stop->start burst).
    assert tracker.invalidate(key=(3, 1)) == 1
    assert tracker.claim((3, 1)).write is True
    # Untouched pairs still coalesce inside the window.
    assert tracker.claim((4, 1)).write is False
    assert tracker.stats()["size"] == 8


def test_user_and_clear_invalidate_still_work():
    tracker, _clock = _warm_tracker(n=64)
    tracker.claim((3, 2))
    tracker.record((3, 2), 1, 2)

    # user_id scan path unchanged: drops every channel for that user.
    assert tracker.invalidate(user_id=3) == 2
    assert tracker.claim((3, 1)).write is True
    assert tracker.claim((3, 2)).write is True

    # Combined key+user_id keeps the union (scan) semantics.
    assert tracker.invalidate(key=(63, 1), user_id=4) == 2

    # No-arg clears the whole tracker.
    tracker.claim((7, 9))
    before = tracker.stats()["size"]
    assert tracker.invalidate() == before
    assert tracker.stats()["size"] == 0
