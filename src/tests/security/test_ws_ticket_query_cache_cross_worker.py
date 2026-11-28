"""WS tickets minted from a session must not revive from a stale query cache.

A gateway ticket is a single-use bearer delegated by an auth session. Both
verifiers read its ``used`` flag with ``fetch_one("SELECT * FROM
auth_ws_tickets WHERE id = ?")``. That per-instance query cache has no
cross-worker invalidation: a ticket consumed -- or a parent session revoked on
logout -- on a sibling worker cannot clear this worker's cached ``used = 0``
row, so the credential stayed redeemable here for the cache TTL. These tests
force the stale entry in, commit the transition through an independent sqlite
handle, and assert the authoritative row is re-read.
"""

import sqlite3

import pytest

from src.core.database.core.execution import _query_reads_ws_ticket_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_TICKET_SQL = "SELECT * FROM auth_ws_tickets WHERE id = ?"
_TICKET_ID = 983_001


def _remote_write(db, query, params):
    """Commit through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _force_stale(db, sql, params, row):
    key = f"one:{sql}:{params}"
    db._cache_put(key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale row must be cached"


def test_ws_ticket_state_read_is_classified():
    assert _query_reads_ws_ticket_state(_TICKET_SQL) is True
    assert (
        _query_reads_ws_ticket_state(
            "SELECT ticket_hash FROM auth_ws_tickets WHERE id = ?"
        )
        is True
    )
    # Scoping controls: unrelated tables and near-miss names stay cacheable.
    assert (
        _query_reads_ws_ticket_state("SELECT id FROM auth_users WHERE id = ?")
        is False
    )
    assert (
        _query_reads_ws_ticket_state(
            "SELECT id FROM auth_ws_tickets_archive WHERE id = ?"
        )
        is False
    )


def test_warm_used_zero_row_cannot_mask_sibling_consumption(db, test_user):
    db.execute(
        "CREATE TABLE IF NOT EXISTS auth_ws_tickets ("
        "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, session_id INTEGER, "
        "ticket_hash TEXT NOT NULL, created_at INTEGER NOT NULL, "
        "expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0)"
    )
    db.execute(
        "INSERT OR REPLACE INTO auth_ws_tickets "
        "(id, user_id, session_id, ticket_hash, created_at, expires_at, used) "
        "VALUES (?, ?, 2, 'ticket-hash', 0, 9999999999999, 0)",
        (_TICKET_ID, test_user.id),
    )
    _force_stale(
        db,
        _TICKET_SQL,
        (_TICKET_ID,),
        {"id": _TICKET_ID, "user_id": 1, "session_id": 2,
         "ticket_hash": "ticket-hash", "used": 0},
    )
    _remote_write(
        db,
        "UPDATE auth_ws_tickets SET used = 1 WHERE id = ? AND used = 0",
        (_TICKET_ID,),
    )
    committed = sqlite3.connect(db.config["path"]).execute(
        "SELECT used FROM auth_ws_tickets WHERE id = ?", (_TICKET_ID,)
    ).fetchone()[0]
    assert committed == 1, "sibling consumption must really be committed"

    fresh = db.fetch_one(_TICKET_SQL, (_TICKET_ID,))
    assert fresh is not None and fresh["used"] == 1, (
        "stale used=0 WS ticket survived a sibling-worker consumption"
    )


def test_ws_ticket_read_does_not_populate_query_cache(db, test_user):
    db.execute(
        "CREATE TABLE IF NOT EXISTS auth_ws_tickets ("
        "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, session_id INTEGER, "
        "ticket_hash TEXT NOT NULL, created_at INTEGER NOT NULL, "
        "expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0)"
    )
    db.execute(
        "INSERT OR REPLACE INTO auth_ws_tickets "
        "(id, user_id, session_id, ticket_hash, created_at, expires_at, used) "
        "VALUES (?, ?, 2, 'ticket-hash', 0, 9999999999999, 0)",
        (_TICKET_ID, test_user.id),
    )
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_TICKET_SQL, (_TICKET_ID,))
    key = f"one:{_TICKET_SQL}:{(_TICKET_ID,)}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "WS-ticket credential read must never be cached"
        )
