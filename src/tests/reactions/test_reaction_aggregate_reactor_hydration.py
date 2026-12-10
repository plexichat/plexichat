"""The shared reaction aggregate stores reactors compactly and searches them.

``get_reactions_batch`` keeps every reactor id of a page in a viewer-independent
base so the per-viewer block filter and ``me`` bit need no extra query.  That
base used to hold a Python list of ints (~36 bytes per reactor) and every
viewer-body miss built a filtered copy and then re-scanned it for ``me`` --
work linear in the reactor count per viewer.  The base now stores sorted
``array('q')`` ids (8 bytes each) and the overlay binary-searches them.

These tests pin the compact representation, the logarithmic overlay work and
the end-to-end per-viewer correctness that must survive it.
"""

from __future__ import annotations

from array import array

import pytest

from src.core.reactions.manager.reactions import (
    _reactor_count_excluding,
    _reactor_present,
)

pytestmark = [pytest.mark.unit]


class _CountingSequence:
    """Sorted sequence that records every element read."""

    def __init__(self, values):
        self._values = sorted(values)
        self.reads = 0

    def __len__(self):
        return len(self._values)

    def __getitem__(self, index):
        self.reads += 1
        return self._values[index]


class _Tripwire:
    """Sequence that fails if anything iterates/indexes it."""

    def __len__(self):
        return 10_000

    def __getitem__(self, index):  # pragma: no cover - must never run
        raise AssertionError("reactor ids were scanned")

    def __iter__(self):  # pragma: no cover - must never run
        raise AssertionError("reactor ids were scanned")


def test_base_stores_sorted_compact_int64_reactors(
    db, reaction_manager, messaging_manager, three_users
):
    owner, second, third = three_users
    group = messaging_manager.create_group(
        owner.id, f"p05-compact-{owner.id}", [second.id, third.id]
    )
    msg = messaging_manager.send_message(owner.id, group.id, "compact reactors")
    reaction_manager.add_reaction(second.id, msg.id, "👍")
    reaction_manager.add_reaction(third.id, msg.id, "👍")

    base = reaction_manager._load_reaction_aggregate_base([msg.id])

    entries = list(base[msg.id].values())
    assert entries
    for entry in entries:
        reactors = entry["user_ids"]
        assert isinstance(reactors, array)
        assert reactors.typecode == "q"
        assert list(reactors) == sorted(reactors)


def test_blocked_overlay_is_logarithmic_in_reactor_count():
    reactors = _CountingSequence(range(0, 8192, 2))
    blocked = {100}

    assert _reactor_count_excluding(reactors, blocked) == 4096 - 1
    # Two binary searches per blocked id (~2 * log2(8192) probes), not a
    # 4096-element scan.
    assert reactors.reads <= 32


def test_empty_block_set_does_not_touch_reactors():
    # No blocked ids: the count is just len(), with zero element reads.
    assert _reactor_count_excluding(_Tripwire(), set()) == 10_000


def test_me_bit_uses_binary_search():
    reactors = _CountingSequence([2, 4, 6])

    assert _reactor_present(reactors, 4) is True
    assert _reactor_present(reactors, 5) is False
    # Two binary searches over three elements, not a scan.
    assert reactors.reads <= 8


def test_batch_block_filter_and_me_survive_compact_reactors(
    db, reaction_manager, messaging_manager, rel_manager, three_users
):
    owner, second, third = three_users
    group = messaging_manager.create_group(
        owner.id, f"p05-view-{owner.id}", [second.id, third.id]
    )
    msg = messaging_manager.send_message(owner.id, group.id, "viewer overlay")
    reaction_manager.add_reaction(second.id, msg.id, "👍")
    reaction_manager.add_reaction(third.id, msg.id, "❤️")
    reaction_manager.add_reaction(owner.id, msg.id, "👍")
    # Block before the first read so the shared base is built fresh.
    rel_manager.block_user(owner.id, second.id)
    reaction_manager._reaction_read_cache.clear()

    owner_view = reaction_manager.get_reactions_batch(owner.id, [msg.id])[msg.id]
    third_view = reaction_manager.get_reactions_batch(third.id, [msg.id])[msg.id]

    # Owner no longer sees the blocked reactor's 👍, but keeps their own.
    assert [p["emoji"] for p in owner_view] == ["👍", "❤️"]
    assert [p["count"] for p in owner_view] == [1, 1]
    assert [p["me"] for p in owner_view] == [True, False]
    # Another viewer still sees both reactors on 👍.
    assert [p["emoji"] for p in third_view] == ["👍", "❤️"]
    assert [p["count"] for p in third_view] == [2, 1]
    assert [p["me"] for p in third_view] == [False, True]
