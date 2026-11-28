"""Media-upload blocklist authz reads must bypass the per-instance query cache.

``BlockingMixin.is_user_blocked`` reads

    "SELECT reason, expires_at FROM media_blocked_users WHERE user_id = ?"

through ``Database.fetch_one`` and feeds a hard upload gate: both ``_upload``
paths raise ``FileUploadError`` before any validation when the verdict is True.
There is no atomic re-check in the write path -- the cached row (or its
absence) IS the verdict.

``fetch_one`` memoised that row in a cache private to one Database instance,
keyed only on SQL + params with a short TTL. ``block_user`` (upsert) and
``unblock_user`` (DELETE) commit from sibling workers and clear only THEIR OWN
Database instance's private query-result cache. A cached blocked row therefore
kept this worker rejecting a legitimately unblocked user (and a cached
"not blocked" None kept admitting a newly blocked user) until the TTL expired
-- a cached row masking a sibling-worker write on an authorization gate.

Reads touching ``media_blocked_users`` now bypass both cache lookup and fill.
The tests force the stale verdict in, commit the sibling write through an
independent sqlite handle, and assert the live authoritative verdict. No sleeps
or wall-clock timing are involved.
"""

import sqlite3

import pytest

from src.core.database.core.execution import _query_reads_media_user_block_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_VERDICT_SQL = (
    "SELECT reason, expires_at FROM media_blocked_users WHERE user_id = ?"
)
_LIST_SQL = (
    "SELECT user_id, reason, blocked_at, blocked_by, expires_at "
    "FROM media_blocked_users ORDER BY blocked_at DESC LIMIT ? OFFSET ?"
)
_USER_ID = 986_020
_PARAMS = (_USER_ID,)


def _remote_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _committed_count(db):
    conn = sqlite3.connect(db.config["path"])
    try:
        return conn.execute(
            "SELECT COUNT(*) FROM media_blocked_users WHERE user_id = ?",
            (_USER_ID,),
        ).fetchone()[0]
    finally:
        conn.close()


@pytest.fixture
def clean_block(db):
    with db._query_cache_lock:
        db._query_cache.clear()
    _remote_write(db, "DELETE FROM media_blocked_users WHERE user_id = ?", (_USER_ID,))
    with db._query_cache_lock:
        db._query_cache.clear()
    return db


def _force_stale(db, value):
    key = f"one:{_VERDICT_SQL}:{_PARAMS}"
    db._cache_put(key, value, db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale verdict must be cached"


def test_media_user_block_state_reads_are_classified():
    assert _query_reads_media_user_block_state(_VERDICT_SQL) is True
    assert _query_reads_media_user_block_state(_LIST_SQL) is True
    assert (
        _query_reads_media_user_block_state(
            "SELECT expires_at FROM media_blocked_users WHERE user_id = ?"
        )
        is True
    )
    # Scoping controls: near-miss tables and other blocklists stay cacheable.
    assert (
        _query_reads_media_user_block_state(
            "SELECT reason FROM media_blocked_users_archive WHERE user_id = ?"
        )
        is False
    )
    assert (
        _query_reads_media_user_block_state(
            "SELECT reason FROM media_blocked_hashes WHERE hash_value = ?"
        )
        is False
    )
    assert (
        _query_reads_media_user_block_state(
            "SELECT expires_at FROM auth_ip_blacklist WHERE ip_index = ?"
        )
        is False
    )
    assert _query_reads_media_user_block_state("SELECT 1 AS x") is False


def test_warm_not_blocked_verdict_cannot_mask_sibling_block(clean_block):
    """A user blocked on a sibling worker is rejected on the next live read."""
    db = clean_block
    warm = db.fetch_one(_VERDICT_SQL, _PARAMS)
    assert warm is None, "user starts unblocked"

    _force_stale(db, None)

    _remote_write(
        db,
        "INSERT INTO media_blocked_users (user_id, reason, blocked_at, expires_at) "
        "VALUES (?, ?, ?, ?)",
        (_USER_ID, "sibling block", 1, None),
    )
    assert _committed_count(db) == 1, "the sibling block must really be committed"

    fresh = db.fetch_one(_VERDICT_SQL, _PARAMS)
    assert fresh is not None, "a stale 'not blocked' None masked a sibling block"
    assert fresh["reason"] == "sibling block"


def test_warm_blocked_verdict_cannot_mask_sibling_unblock(clean_block):
    """A user unblocked on a sibling worker is admitted on the next live read."""
    db = clean_block
    _remote_write(
        db,
        "INSERT INTO media_blocked_users (user_id, reason, blocked_at, expires_at) "
        "VALUES (?, ?, ?, ?)",
        (_USER_ID, "sibling block", 1, None),
    )
    with db._query_cache_lock:
        db._query_cache.clear()
    warm = db.fetch_one(_VERDICT_SQL, _PARAMS)
    assert warm is not None and warm["reason"] == "sibling block", (
        "user starts blocked"
    )

    _force_stale(db, warm)

    _remote_write(
        db, "DELETE FROM media_blocked_users WHERE user_id = ?", (_USER_ID,)
    )
    assert _committed_count(db) == 0, "the sibling unblock must really be committed"

    fresh = db.fetch_one(_VERDICT_SQL, _PARAMS)
    assert fresh is None, "a stale blocked row masked a sibling-worker unblock"


def test_media_user_block_state_read_does_not_populate_query_cache(clean_block):
    db = clean_block
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_VERDICT_SQL, _PARAMS)
    key = f"one:{_VERDICT_SQL}:{_PARAMS}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "media blocklist authz read must never warm the result cache"
        )
    db.fetch_all(_LIST_SQL, (10, 0))
    with db._query_cache_lock:
        assert f"all:{_LIST_SQL}:(10, 0)" not in db._query_cache

    # A non-auth SELECT remains cacheable -- the fix is scoped, not global.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
