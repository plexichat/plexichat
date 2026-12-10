"""Regression: bulk presence reads replace per-member queries with bounded batches.

The guild/roster and fan-out paths can ask for presence for an arbitrary number
of members. Resolving that list with one ``get_presence`` call per member costs
several DB round trips per user (an expired-status cleanup plus the joined
select) and builds an ``IN (...)`` statement that grows without bound. The
bulk path must instead issue a constant number of statements per 500 ids, with
each ``IN (...)`` clause binding at most 500 user ids.

These tests measure the query count directly through request metrics (the same
way the other N+1 regressions in this repo are pinned) and assert both the
reduction and the 500-id bound.
"""

import math
from unittest.mock import patch

import pytest

from src.core.database.cache.base import mem_cache_clear_pattern
from src.core.presence.models import UserStatus

pytestmark = pytest.mark.presence

_CHUNK = 500


def _cold(db):
    """Start from a cold cache so the measurement cannot hide extra queries."""
    mem_cache_clear_pattern("*")
    with db._query_cache_lock:
        db._query_cache.clear()
    db.reset_request_metrics()


def _seed_presence(db, user_ids):
    """Insert presence rows directly (bulk reads do not require auth users)."""
    now = 1700000000000
    db.execute_many(
        "INSERT OR REPLACE INTO pres_presence (user_id, status, last_seen, updated_at) VALUES (?, ?, ?, ?)",
        [(uid, UserStatus.ONLINE.value, now, now) for uid in user_ids],
    )


def _seed_details(db, user_id, text="busy", emoji=":x:", activity="Playing"):
    """Insert custom status + activity rows for one user."""
    now = 1700000000000
    db.execute(
        "INSERT OR REPLACE INTO pres_custom_status "
        "(user_id, text, emoji, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
        (user_id, text, emoji, None, now),
    )
    db.execute(
        "INSERT OR REPLACE INTO pres_activity "
        "(user_id, activity_type, name, details, url, state, start_timestamp, "
        "end_timestamp, large_image, large_text, small_image, small_text, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            user_id,
            "playing",
            activity,
            "details",
            None,
            "state",
            None,
            None,
            "large",
            "large text",
            None,
            None,
            now,
        ),
    )


def _count_queries(db):
    return db.get_request_metrics()["query_count"]


def test_bulk_presence_replaces_per_member_queries(db, presence_manager):
    ids = list(range(1, 41))
    _seed_presence(db, ids)

    # BEFORE: the naive per-member loop (one get_presence per id, cache forced
    # cold on purpose so the DB work is visible in request metrics).
    _cold(db)
    before = {}
    for uid in ids:
        before[uid] = presence_manager.get_presence(uid, use_cache=False)
    per_member_queries = _count_queries(db)

    # AFTER: one bulk call, chunked into bounded IN (...) statements.
    _cold(db)
    after = presence_manager.get_presences(ids)
    bulk_queries = _count_queries(db)

    assert [p.user_id for p in after] == ids
    assert {p.user_id: p.status for p in after} == {
        uid: UserStatus.ONLINE for uid in ids
    }
    # Result parity with the replaced loop.
    assert {p.user_id: p.status for p in after} == {
        uid: p.status for uid, p in before.items()
    }

    # One chunk, two statements (joined presence/custom-status/activity read
    # plus the custom-status cleanup) instead of two statements per member.
    assert per_member_queries >= len(ids)
    assert bulk_queries <= 6, f"bulk presence issued {bulk_queries} queries"
    assert bulk_queries < per_member_queries, (
        f"expected fewer queries than the {per_member_queries}-query per-member "
        f"loop, got {bulk_queries}"
    )


def test_bulk_presence_in_clauses_are_bounded_to_500(db, presence_manager):
    ids = list(range(1, 1102))  # 1101 ids -> ceil(1101 / 500) == 3 chunks
    _seed_presence(db, ids)
    _cold(db)

    with (
        patch.object(db, "fetch_all", wraps=db.fetch_all) as fetch_all,
        patch.object(db, "execute", wraps=db.execute) as execute,
    ):
        result = presence_manager.get_presences(ids)

    assert len(result) == len(ids)
    assert [p.user_id for p in result] == ids
    assert all(p.status == UserStatus.ONLINE for p in result)

    # ``fetch_all`` routes through ``execute`` internally, so inspect each
    # call site separately rather than summing the two recorders.
    select_sqls = [
        call.args[0]
        for call in fetch_all.call_args_list
        if isinstance(call.args[0], str) and " IN (" in call.args[0]
    ]
    cleanup_sqls = [
        call.args[0]
        for call in execute.call_args_list
        if isinstance(call.args[0], str)
        and "DELETE FROM pres_custom_status" in call.args[0]
    ]
    chunks = math.ceil(len(ids) / _CHUNK)
    # One joined SELECT plus one cleanup statement per chunk. The three
    # per-table reads (presence / custom status / activity) are one statement:
    # a remote database would otherwise pay three round trips per chunk.
    assert len(select_sqls) == chunks
    assert len(cleanup_sqls) == chunks
    for sql in select_sqls + cleanup_sqls:
        placeholders = sql.count("?")
        assert placeholders <= _CHUNK + 1, (
            f"IN clause bound {placeholders} variables: {sql.strip()}"
        )

    # Constant-query scaling: the bulk read costs one bounded batch per 500
    # ids, never one query per member.
    expected_queries = 2 * chunks
    assert _count_queries(db) == expected_queries


def test_bulk_read_matches_single_read_for_custom_status_and_activity(
    db, presence_manager
):
    """The joined bulk select hydrates the same presence the single read does.

    Presence, custom status and activity live in three tables keyed by the
    same ``user_id``; folding their reads into one join must not drop or
    reorder any field.
    """
    ids = [9_800_001, 9_800_002]
    _seed_presence(db, ids)
    _seed_details(db, ids[0])
    _cold(db)

    bulk = {p.user_id: p for p in presence_manager.get_presences(ids)}

    for uid in ids:
        single = presence_manager.get_presence(uid, use_cache=False)
        assert bulk[uid].status == single.status
        assert bulk[uid].last_seen == single.last_seen
        assert bulk[uid].updated_at == single.updated_at
        assert (bulk[uid].custom_status is None) == (single.custom_status is None)
        if single.custom_status is not None:
            assert bulk[uid].custom_status.text == single.custom_status.text
            assert bulk[uid].custom_status.emoji == single.custom_status.emoji
        assert (bulk[uid].activity is None) == (single.activity is None)
        if single.activity is not None:
            assert bulk[uid].activity.name == single.activity.name
            assert bulk[uid].activity.details == single.activity.details
            assert bulk[uid].activity.state == single.activity.state
            # ``created_at`` is deliberately not compared: the single read has
            # never carried it while the bulk read always did. This change
            # preserves the bulk projection, it does not reconcile the two.
