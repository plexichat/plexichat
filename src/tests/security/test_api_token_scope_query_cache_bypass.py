"""API-token scope reads must bypass the per-instance query cache.

``auth_api_access_token_scopes`` holds the per-token authorization grants that
gate scope-restricted endpoints. ``list_api_access_token_scopes`` loaded them
through ``Database.fetch_all``, whose result cache is private to one Database
instance and has no cross-worker invalidation. A sibling worker's
``remove_api_access_token_scope`` (a DELETE) could not clear this instance's
cached scope list, so a revoked scope kept granting access here until the short
TTL expired -- the token's ``revoked`` flag is re-checked on warm verify hits,
but the scope verdict was not. Reads touching the table are now classified as
auth state and bypass both the cache lookup and the cache fill. The tests force
a stale entry and commit the scope removal through an independent sqlite handle
(a sibling worker); no sleeps or wall-clock timing are involved.
"""

import sqlite3

import pytest

from src.core.database.core.execution import _query_reads_api_token_scope_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

# Exact projection (and whitespace) used by list_api_access_token_scopes().
_SCOPE_SQL = (
    "SELECT * FROM auth_api_access_token_scopes\n"
    "               WHERE token_id = ? ORDER BY created_at ASC"
)
_TOKEN_ID = 982_004
_SCOPE_ID = 983_004


def _remote_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _seed_token(db, token_id):
    db.execute(
        "INSERT OR REPLACE INTO auth_api_access_tokens "
        "(id, token_index, token_encrypted, created_at, revoked, scope_mode) "
        "VALUES (?, ?, ?, ?, 0, 'all')",
        (token_id, f"scope-cache-idx-{token_id}", "encrypted", 0),
    )


def _seed_scope(db, scope_id, token_id):
    db.execute(
        "INSERT OR REPLACE INTO auth_api_access_token_scopes "
        "(id, token_id, scope_type, value, created_at) VALUES (?, ?, ?, ?, ?)",
        (scope_id, token_id, "server", "999001", 0),
    )


def _force_stale(db, params, rows):
    key = f"all:{_SCOPE_SQL}:{params}"
    db._cache_put(key, list(rows), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale scope rows must be cached"


def test_api_token_scope_state_reads_are_classified():
    assert _query_reads_api_token_scope_state(_SCOPE_SQL) is True
    assert (
        _query_reads_api_token_scope_state(
            "SELECT scope_type FROM auth_api_access_token_scopes WHERE id = ?"
        )
        is True
    )
    # Scoping controls: the token table itself has a separate classifier and
    # near-miss table names stay cacheable.
    assert (
        _query_reads_api_token_scope_state(
            "SELECT revoked FROM auth_api_access_tokens WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_api_token_scope_state("SELECT id FROM auth_users WHERE id = ?")
        is False
    )
    assert (
        _query_reads_api_token_scope_state(
            "SELECT id FROM auth_api_access_token_scope_events WHERE id = ?"
        )
        is False
    )


def test_warm_scope_grant_cannot_mask_sibling_removal(db):
    """A scope removed by a peer worker is gone on the next authoritative read."""
    _seed_token(db, _TOKEN_ID)
    _seed_scope(db, _SCOPE_ID, _TOKEN_ID)
    assert db.fetch_all(_SCOPE_SQL, (_TOKEN_ID,))

    _force_stale(
        db,
        (_TOKEN_ID,),
        [
            {
                "id": _SCOPE_ID,
                "token_id": _TOKEN_ID,
                "scope_type": "server",
                "value": "999001",
            }
        ],
    )
    _remote_write(
        db,
        "DELETE FROM auth_api_access_token_scopes WHERE id = ? AND token_id = ?",
        (_SCOPE_ID, _TOKEN_ID),
    )
    conn = sqlite3.connect(db.config["path"])
    try:
        remaining = conn.execute(
            "SELECT COUNT(*) FROM auth_api_access_token_scopes WHERE id = ?",
            (_SCOPE_ID,),
        ).fetchone()[0]
    finally:
        conn.close()
    assert remaining == 0, "the sibling scope removal must really be committed"

    fresh = db.fetch_all(_SCOPE_SQL, (_TOKEN_ID,))
    assert fresh == [], "stale revoked scope survived a sibling-worker removal"


def test_api_token_scope_read_does_not_populate_query_cache(db):
    tid = _TOKEN_ID + 1
    sid = _SCOPE_ID + 1
    _seed_token(db, tid)
    _seed_scope(db, sid, tid)
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_all(_SCOPE_SQL, (tid,))
    key = f"all:{_SCOPE_SQL}:{(tid,)}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "API-token scope revocation read must never be cached"
        )
