"""Session revocation reads must bypass the per-instance query cache.

``auth_sessions`` carries the ``revoked`` flag that gates every session bearer
token. ``VerificationMixin.verify_token`` invalidates its process-local
``token_verify:*`` verdicts on a revoke, but the authoritative re-read in
``_verify_session_token`` went through ``Database.fetch_one``, whose result
cache is private to one Database instance. A sibling worker's logout / device /
bulk revoke could not clear this instance's cached ``revoked = 0`` row, so a
revoked session kept authenticating here until the short TTL expired. Reads
touching the table are now classified as auth state and bypass both the cache
lookup and the cache fill. The tests force a stale entry, commit the revoke via
an independent sqlite handle (a sibling worker), and assert the authoritative
row is re-read -- no sleeps or wall-clock timing involved.
"""

import sqlite3

import pytest

from src.core.database.core.execution import _query_reads_auth_session_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_SESSION_SQL = "SELECT id, user_id, revoked, token_hash FROM auth_sessions WHERE id = ?"
_SESSION_ID = 981_002


def _remote_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _seed_session(db, sid, uid, revoked):
    db.execute(
        "INSERT OR REPLACE INTO auth_sessions "
        "(id, user_id, token_hash, created_at, expires_at, last_activity, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (sid, uid, "session-hash", 0, 9999999999999, 0, revoked),
    )


def _force_stale(db, sql, params, row):
    key = f"one:{sql}:{params}"
    db._cache_put(key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale row must be cached"


def test_auth_session_state_reads_are_classified():
    assert _query_reads_auth_session_state(_SESSION_SQL) is True
    assert (
        _query_reads_auth_session_state(
            "SELECT revoked FROM auth_sessions WHERE user_id = ?"
        )
        is True
    )
    # Scoping controls: other credential state is classified separately and
    # near-miss table names stay cacheable.
    assert (
        _query_reads_auth_session_state("SELECT id FROM auth_users WHERE id = ?")
        is False
    )
    assert (
        _query_reads_auth_session_state(
            "SELECT id FROM auth_api_access_tokens WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_auth_session_state(
            "SELECT id FROM auth_sessions_archive WHERE id = ?"
        )
        is False
    )


def test_warm_revoked_zero_row_cannot_mask_sibling_revoke(db, test_user):
    """The authoritative re-check is never served from a stale cache row."""
    _seed_session(db, _SESSION_ID, test_user.id, 0)
    _force_stale(
        db,
        _SESSION_SQL,
        (_SESSION_ID,),
        {
            "id": _SESSION_ID,
            "user_id": test_user.id,
            "revoked": 0,
            "token_hash": "session-hash",
        },
    )
    _remote_write(
        db,
        "UPDATE auth_sessions SET revoked = 1 WHERE id = ?",
        (_SESSION_ID,),
    )
    committed = (
        sqlite3.connect(db.config["path"])
        .execute("SELECT revoked FROM auth_sessions WHERE id = ?", (_SESSION_ID,))
        .fetchone()[0]
    )
    assert committed == 1, "the sibling revoke must really be committed"

    fresh = db.fetch_one(_SESSION_SQL, (_SESSION_ID,))
    assert fresh is not None and fresh["revoked"] == 1, (
        "stale revoked=0 session survived a sibling-worker revoke"
    )


def test_auth_session_read_does_not_populate_query_cache(db, test_user):
    sid = _SESSION_ID + 1
    _seed_session(db, sid, test_user.id, 0)
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_SESSION_SQL, (sid,))
    key = f"one:{_SESSION_SQL}:{(sid,)}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "session revocation read must never be cached"
        )
