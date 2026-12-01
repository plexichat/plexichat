"""Regression: concurrent unread bumps must not lose an increment.

``notif_unread`` is a shared counter table (one row per user/conversation)
that every worker writes to. ``_update_unread_count`` used to do a
read-modify-write: SELECT the current totals, compute the new ones in Python,
then write them back absolutely. Under ``--scale backend=N`` / multiple nodes
two workers can therefore read the same snapshot and the second write silently
overwrites the first worker's increment -- a classic lost update on the badge.

The sibling bulk fan-out path (``_bump_unread_counts_bulk``) already applies
increments in SQL, so the single-notification path must do the same.
"""

import pytest

pytestmark = [pytest.mark.notifications]


def test_unread_increment_survives_worker_interleave(notification_manager, db):
    """A bump interleaved with another worker's bump must count both."""
    uid, conv = 4_242_420, 4_242_421
    db.execute(
        "INSERT INTO notif_unread "
        "(id, user_id, conversation_id, unread_count, mention_count, updated_at) "
        "VALUES (?, ?, ?, 1, 1, 1000)",
        (9_000_100, uid, conv),
    )

    real_fetch_one = db.fetch_one
    state = {"interleaved": False}

    def interleaving_fetch_one(query, params=(), **kwargs):
        row = real_fetch_one(query, params, **kwargs)
        if (
            not state["interleaved"]
            and "notif_unread" in query
            and query.lstrip().upper().startswith("SELECT")
        ):
            # Worker B completes a whole bump against the same shared row
            # between worker A's SELECT and A's write.
            state["interleaved"] = True
            notification_manager._update_unread_count(
                uid, conv, None, None, is_mention=False
            )
        return row

    db.fetch_one = interleaving_fetch_one
    try:
        notification_manager._update_unread_count(
            uid, conv, None, None, is_mention=False
        )
    finally:
        db.fetch_one = real_fetch_one

    assert state["interleaved"]
    totals = notification_manager.get_unread_totals(uid)
    # Two bumps on a row seeded at 1/1 -> 3/1 (neither bump is a mention).
    assert (totals.unread_count, totals.mention_count) == (3, 1), (
        "lost increment across workers: "
        f"{totals.unread_count}/{totals.mention_count}, expected 3/1"
    )
