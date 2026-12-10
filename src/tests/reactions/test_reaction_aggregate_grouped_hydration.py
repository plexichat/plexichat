"""The batch reaction aggregate hydrates one row per emoji group.

``_load_reaction_aggregate_base`` used to ship every reactor row through the
driver and group them in Python.  A message page of 100 messages can carry tens
of thousands of reaction rows while each message holds only a handful of
distinct emoji, and the per-row dict hydration dominated the load.  The
database now groups (``GROUP BY message_id, emoji, ...``) and concatenates the
reactor ids (``GROUP_CONCAT`` / ``STRING_AGG``); Python only parses the ids into
the same sorted, compact int64 arrays.

These tests pin the grouped row count, the exact id parsing (including legacy
non-numeric ids, which must never become a viewer identity) and the pill order
that the aggregate feeds into ``get_reactions_batch``.
"""

from __future__ import annotations

import pytest

from src.core.reactions.manager.reactions import _parse_reactor_ids

pytestmark = [pytest.mark.unit]


def _aggregate_rows(db, monkeypatch, loader):
    """Run ``loader`` and return the row counts of each aggregate fetch."""
    seen: list[int] = []
    original = db.fetch_all

    def counting_all(query, params=None):
        rows = original(query, params)
        if "reaction_aggregate_base" in (query or ""):
            seen.append(len(rows))
        return rows

    monkeypatch.setattr(db, "fetch_all", counting_all)
    return loader(), seen


def test_aggregate_hydrates_one_row_per_emoji_group(
    db, reaction_manager, messaging_manager, three_users, monkeypatch
):
    owner, second, third = three_users
    group = messaging_manager.create_group(
        owner.id, f"grouped-agg-{owner.id}", [second.id, third.id]
    )
    msg = messaging_manager.send_message(owner.id, group.id, "grouped hydration")
    for user in (owner, second, third):
        reaction_manager.add_reaction(user.id, msg.id, "👍")
        reaction_manager.add_reaction(user.id, msg.id, "❤️")

    base, seen = _aggregate_rows(
        db,
        monkeypatch,
        lambda: reaction_manager._load_reaction_aggregate_base([msg.id]),
    )

    # Six reaction rows collapse into two grouped rows before they ever reach
    # the driver/Python: one per emoji, not one per reactor.
    assert seen == [2]
    assert len(base[msg.id]) == 2
    for entry in base[msg.id].values():
        assert len(entry["user_ids"]) == 3
        assert list(entry["user_ids"]) == sorted(entry["user_ids"])


def test_aggregate_preserves_first_reaction_pill_order(
    db, reaction_manager, messaging_manager, three_users
):
    owner, second, third = three_users
    group = messaging_manager.create_group(
        owner.id, f"grouped-order-{owner.id}", [second.id, third.id]
    )
    msg = messaging_manager.send_message(owner.id, group.id, "pill order")
    reaction_manager.add_reaction(owner.id, msg.id, "👍")
    reaction_manager.add_reaction(second.id, msg.id, "❤️")
    reaction_manager.add_reaction(third.id, msg.id, "👍")
    reaction_manager._reaction_read_cache.clear()

    pills = reaction_manager.get_reactions_batch(owner.id, [msg.id])[msg.id]

    # 👍 was first seen before ❤️, so it stays first even though its group is
    # the larger one and rows from it arrive later too.
    assert [p["emoji"] for p in pills] == ["👍", "❤️"]
    assert [p["count"] for p in pills] == [2, 1]


def test_aggregate_skips_legacy_non_numeric_reactor_ids(
    db, reaction_manager, messaging_manager, three_users
):
    owner, second, third = three_users
    group = messaging_manager.create_group(
        owner.id, f"grouped-legacy-{owner.id}", [second.id, third.id]
    )
    msg = messaging_manager.send_message(owner.id, group.id, "legacy ids")
    reaction_manager.add_reaction(second.id, msg.id, "👍")
    db.execute(
        "INSERT INTO react_reactions "
        "(id, message_id, user_id, emoji, is_custom, custom_emoji_id, created_at) "
        "VALUES (?, ?, ?, ?, 0, NULL, ?)",
        (9_900_000_001, msg.id, "legacy-not-an-int", "👍", 1),
    )

    base = reaction_manager._load_reaction_aggregate_base([msg.id])

    [entry] = base[msg.id].values()
    # The junk id is skipped, exactly like the old per-row hydration; the real
    # reactor survives and no corrupt value becomes a viewer identity.
    assert list(entry["user_ids"]) == [second.id]


def test_parse_reactor_ids_tolerates_junk_tokens():
    assert _parse_reactor_ids(None) == []
    assert _parse_reactor_ids("") == []
    assert _parse_reactor_ids("3,1,2") == [3, 1, 2]
    assert _parse_reactor_ids("3,junk,2,") == [3, 2]
