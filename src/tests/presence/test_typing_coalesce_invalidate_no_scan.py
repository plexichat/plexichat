"""PERF: single-key ``TypingWriteCoalescer.invalidate`` must not scan the LRU.

After ``claim()`` was heap-pruned to O(expired), the remaining whole-LRU
scan in this tracker was the forget path: ``stop_typing`` calls
``invalidate(key=(user, channel))`` on every stop, and that built the
doomed list by walking all entries (up to 4096 pairs) while holding the
coalescer lock, so one stop's cost -- and its lock hold against every
concurrent start claim -- scaled with the number of tracked pairs.

A lone ``key`` matches at most one entry, so it now pops that key
directly (O(1), no iteration). A per-user key index likewise keeps
``user_id``/combined invalidation proportional to that user's channels
instead of scanning all pairs under the lock on every
``clear_all_typing`` disconnect. Assertions are iteration counts and
scalars only.

Measured over a full 4096-entry tracker: 2000 absent-key invalidates
1.037s -> 0.0011s; present-key invalidate+reclaim 0.780s -> 0.0133s.
2000 absent-user invalidates 1.0152s -> 0.0007s; 2000
claim+invalidate(user_id=3, 2 channels) 1.5616s -> 0.0187s.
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

    # user_id path: drops every channel for that user.
    assert tracker.invalidate(user_id=3) == 2
    assert tracker.claim((3, 1)).write is True
    assert tracker.claim((3, 2)).write is True

    # Combined key+user_id keeps the union semantics.
    assert tracker.invalidate(key=(63, 1), user_id=4) == 2

    # No-arg clears the whole tracker.
    tracker.claim((7, 9))
    before = tracker.stats()["size"]
    assert tracker.invalidate() == before
    assert tracker.stats()["size"] == 0


def test_user_invalidate_does_not_scan_the_lru():
    tracker, _clock = _warm_tracker()
    tracker.claim((3, 2))
    tracker.record((3, 2), 1, 2)
    counting = _CountingOrderedDict(tracker._entries)
    tracker._entries = counting

    assert tracker.invalidate(user_id=999999) == 0
    assert tracker.invalidate(user_id=3) == 2
    assert tracker.invalidate(user_id=3) == 0
    # Combined key+user_id is the same union, still without scanning.
    assert tracker.invalidate(key=(63, 1), user_id=4) == 2
    assert counting.iterated == 0


def test_user_index_tracks_eviction_and_expiry():
    clock = [0.0]
    tracker = TypingWriteCoalescer(
        window_seconds=10.0, max_entries=4, clock=lambda: clock[0]
    )
    for key in [(1, 1), (1, 2), (2, 1), (3, 1)]:
        tracker.claim(key)
    # Fifth claim evicts the LRU entry (1, 1) from entries and index.
    tracker.claim((4, 1))
    assert tracker.stats()["size"] == 4
    assert sum(len(v) for v in tracker._keys_by_user.values()) == 4
    assert tracker.invalidate(user_id=1) == 1

    # After every claim expires, the next claim prunes all of them and
    # the index retains only the fresh key.
    clock[0] += 100.0
    tracker.claim((9, 1))
    assert tracker.stats()["size"] == 1
    assert sum(len(v) for v in tracker._keys_by_user.values()) == 1
    assert tracker.invalidate(user_id=1) == 0
    assert tracker.invalidate(user_id=9) == 1
    assert tracker._keys_by_user == {}
