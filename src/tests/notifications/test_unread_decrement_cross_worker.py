"""Regression: concurrent unread-counter decrements must not lose a bump.

``notif_unread`` is a shared counter table (one row per user/conversation) that
every worker writes to. The increment path was made atomic in SQL, but the
decrement helpers (``_decrement_unread_count`` / ``_decrement_mention_count`` /
``_decrement_unread_conversation_counts``) still did a read-modify-write: SELECT
the current totals, compute ``max(0, total - amount)`` in Python, then write the
absolute value back. Under ``--scale backend=N`` a sibling worker can increment
the same row between that read and write, and the absolute write silently
resurrects the stale snapshot -- a lost update on the badge (the new message's
unread/mention is dropped).

The fix applies the subtraction relative to the row's current value in one
statement (``CASE WHEN col > ? THEN col - ? ELSE 0 END``), which keeps the
portable clamp while never overwriting a concurrent increment.
"""

import pytest

pytestmark = [pytest.mark.notifications]


def _seed(db, uid, conv, unread, mention, row_id):
    db.execute(
        "INSERT INTO notif_unread "
        "(id, user_id, conversation_id, unread_count, mention_count, updated_at) "
        "VALUES (?, ?, ?, ?, ?, 1000)",
        (row_id, uid, conv, unread, mention),
    )


def _bump(execute, uid, conv):
    """A sibling worker's increment of the same shared row."""
    execute(
        "UPDATE notif_unread SET unread_count = unread_count + 1, "
        "mention_count = mention_count + 1 WHERE user_id = ? AND conversation_id = ?",
        (uid, conv),
    )


def test_unread_decrement_keeps_concurrent_increment(notification_manager, db):
    uid, conv = 4_242_520, 4_242_521
    _seed(db, uid, conv, 5, 5, 9_000_200)

    real_execute = db.execute
    fired = {"n": 0}

    def racing_execute(query, params=(), **kwargs):
        normalized = " ".join(query.split()).upper()
        if fired["n"] == 0 and normalized.startswith("UPDATE NOTIF_UNREAD"):
            fired["n"] += 1
            # Worker B completes a bump after worker A's statement was built
            # but before A's write is applied.
            _bump(real_execute, uid, conv)
        return real_execute(query, params, **kwargs)

    db.execute = racing_execute
    try:
        notification_manager._decrement_unread_count(uid, conv)
    finally:
        db.execute = real_execute

    assert fired["n"] == 1
    totals = notification_manager.get_unread_totals(uid)
    # Seeded 5 + sibling bump 1 - our decrement 1 = 5. A lost update writes the
    # stale snapshot back and leaves 4.
    assert totals.unread_count == 5
    assert totals.mention_count == 6


def test_mention_decrement_keeps_concurrent_increment(notification_manager, db):
    uid, conv = 4_242_530, 4_242_531
    _seed(db, uid, conv, 5, 5, 9_000_201)

    real_execute = db.execute
    fired = {"n": 0}

    def racing_execute(query, params=(), **kwargs):
        normalized = " ".join(query.split()).upper()
        if fired["n"] == 0 and normalized.startswith("UPDATE NOTIF_UNREAD"):
            fired["n"] += 1
            _bump(real_execute, uid, conv)
        return real_execute(query, params, **kwargs)

    db.execute = racing_execute
    try:
        notification_manager._decrement_mention_count(uid, conv)
    finally:
        db.execute = real_execute

    assert fired["n"] == 1
    totals = notification_manager.get_unread_totals(uid)
    assert totals.mention_count == 5
    assert totals.unread_count == 6


def test_bulk_decrement_keeps_concurrent_increment(notification_manager, db):
    uid, conv = 4_242_540, 4_242_541
    _seed(db, uid, conv, 5, 5, 9_000_202)

    real_execute = db.execute
    real_execute_many = db.execute_many
    fired = {"n": 0}

    def racing_execute_many(query, params_list):
        if fired["n"] == 0:
            fired["n"] += 1
            # A sibling worker bumps the row after the batch SELECT that fed
            # the absolute updates but before execute_many applies them.
            _bump(real_execute, uid, conv)
        return real_execute_many(query, params_list)

    db.execute_many = racing_execute_many
    try:
        notification_manager._decrement_unread_conversation_counts(
            uid, {conv: (1, 1)}
        )
    finally:
        db.execute_many = real_execute_many

    assert fired["n"] == 1
    totals = notification_manager.get_unread_totals(uid)
    # Seeded 5/5 + bump -> 6/6, then a 1/1 decrement -> 5/5. The stale-snapshot
    # write would leave 4/4.
    assert (totals.unread_count, totals.mention_count) == (5, 5)
