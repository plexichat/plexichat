"""Member-timeout authorization state must bypass the per-instance query cache.

``srv_members.timeout_until`` is the authoritative timeout flag consumed by
``ServersManager.is_timed_out`` through
``fetch_one("SELECT * FROM srv_members WHERE server_id = ? AND user_id = ?")``.
That read used to be memoised in ``Database``'s private per-instance
query-result cache (keyed only on SQL + params, ~1s TTL). A timeout committed by
a sibling worker (another process / another sqlite handle) cannot invalidate
that private cache, so this worker kept observing the cached untimed-out row and
``is_timed_out`` kept returning False -- a timed-out member retained interaction
rights until the TTL expired.

Reads touching ``srv_members`` now bypass both cache lookup and fill. The test
forces the stale row in, commits the timeout through an independent sqlite
handle (a sibling worker), and asserts the fresh authoritative verdict. No
sleeps or wall-clock timing are involved.
"""

import sqlite3
import time

import pytest

from src.core.database.core.execution import _query_reads_member_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

# Exact projection used by the get_member() -> is_timed_out() authz path.
_MEMBER_SQL = "SELECT * FROM srv_members WHERE server_id = ? AND user_id = ?"
_SERVER_ID = 991_014
_USER_ID = 991_014
_MEMBER_ID = 991_014


def _remote_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _seed(db, timeout_until):
    db.execute(
        "INSERT OR REPLACE INTO srv_servers "
        "(id, name, owner_id, created_at, updated_at) VALUES (?, ?, ?, 0, 0)",
        (_SERVER_ID, "member-timeout-cache-server", _USER_ID),
    )
    db.execute(
        "INSERT OR REPLACE INTO srv_members "
        "(id, server_id, user_id, joined_at, updated_at, timeout_until) "
        "VALUES (?, ?, ?, 0, 0, ?)",
        (_MEMBER_ID, _SERVER_ID, _USER_ID, timeout_until),
    )


def _force_stale(db, params, row):
    key = f"one:{_MEMBER_SQL}:{params}"
    db._cache_put(key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale member row must be cached"


def test_member_state_reads_are_classified():
    assert _query_reads_member_state(_MEMBER_SQL) is True
    assert (
        _query_reads_member_state("SELECT timeout_until FROM srv_members WHERE id = ?")
        is True
    )
    # Scoping controls: junction tables, other authz tables and ordinary reads
    # stay cacheable -- the classification is table-boundary precise.
    assert (
        _query_reads_member_state(
            "SELECT role_id FROM srv_member_roles WHERE member_id = ?"
        )
        is False
    )
    assert _query_reads_member_state("SELECT id FROM srv_servers WHERE id = ?") is False
    assert (
        _query_reads_member_state("SELECT 1 FROM srv_bans WHERE user_id = ?") is False
    )
    assert _query_reads_member_state("SELECT 1 AS x") is False


def test_warm_member_row_cannot_mask_sibling_timeout(db):
    """A member timed out on a sibling worker is seen as timed out on next read."""
    _seed(db, None)
    warm = db.fetch_one(_MEMBER_SQL, (_SERVER_ID, _USER_ID))
    assert warm is not None and warm["timeout_until"] is None

    # This is the entry a remote timeout has no way to invalidate.
    _force_stale(db, (_SERVER_ID, _USER_ID), warm)

    future = int(time.time()) + 3600
    _remote_write(
        db,
        "UPDATE srv_members SET timeout_until = ?, timeout_reason = ? "
        "WHERE server_id = ? AND user_id = ?",
        (future, "cross-worker timeout", _SERVER_ID, _USER_ID),
    )
    committed = (
        sqlite3.connect(db.config["path"])
        .execute(
            "SELECT timeout_until FROM srv_members WHERE server_id = ? AND user_id = ?",
            (_SERVER_ID, _USER_ID),
        )
        .fetchone()[0]
    )
    assert committed == future, "the sibling timeout must really be committed"

    fresh = db.fetch_one(_MEMBER_SQL, (_SERVER_ID, _USER_ID))
    assert fresh is not None
    assert fresh["timeout_until"] == future, (
        "stale cached untimed-out row survived a sibling-worker timeout"
    )
    # The is_timed_out() verdict must now be True.
    assert fresh["timeout_until"] > int(time.time())


def test_member_state_read_does_not_populate_query_cache(db):
    _seed(db, None)
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_MEMBER_SQL, (_SERVER_ID, _USER_ID))
    key = f"one:{_MEMBER_SQL}:{(_SERVER_ID, _USER_ID)}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "member-timeout authz read must never warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not global.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
