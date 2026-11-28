"""IP-blacklist authz reads must bypass the per-instance query cache.

``IpBlacklistMixin.is_ip_blocked`` reads

    "SELECT expires_at FROM auth_ip_blacklist "
    "WHERE ip_index = ? OR (ip_index = ? AND ? != '')"

through ``Database.fetch_one`` and feeds ``IPBlockingMiddleware``, which is the
outermost request gate: every HTTP/WS request from a listed IP is rejected with
403. ``get_blocked_ips`` is the matching admin listing. Unlike the single-use
token tables, this verdict has NO atomic re-check in the write path -- the
cached ``expires_at`` row (or its absence) IS the verdict.

``fetch_one`` memoised that row in a cache private to one Database instance,
keyed only on SQL + params with a short TTL. ``block_ip`` (upsert) and
``unblock_ip`` (DELETE) commit from sibling workers and clear only THEIR OWN
Database instance's private query-result cache; the shared ``ip_blocked:*``
verdict cache those writes invalidate is a different tier and does not reach
the per-instance query-result cache. A cached blocked row therefore kept this
worker rejecting a legitimately unblocked IP until the TTL expired -- a cached
row masking a sibling-worker write on the request gate (the cache cannot serve
a cached ``None``, but every non-None verdict row is memoised; classification
is table-wide so both directions are covered).

Reads touching ``auth_ip_blacklist`` now bypass both cache lookup and fill.
The tests force the stale verdict in, commit the sibling write through an
independent sqlite handle, and assert the live authoritative verdict. No sleeps
or wall-clock timing are involved.
"""

import sqlite3

import pytest

from src.core.database.core.execution import _query_reads_ip_blocklist_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_VERDICT_SQL = (
    "SELECT expires_at FROM auth_ip_blacklist "
    "WHERE ip_index = ? OR (ip_index = ? AND ? != '')"
)
_LIST_SQL = (
    "SELECT * FROM auth_ip_blacklist ORDER BY blocked_at DESC LIMIT ? OFFSET ?"
)
_IP_INDEX = "sec190-ip-index"
_LEGACY_INDEX = ""
_PARAMS = (_IP_INDEX, _LEGACY_INDEX, _LEGACY_INDEX)


@pytest.fixture
def clean_ip(db):
    with db._query_cache_lock:
        db._query_cache.clear()
    db.execute("DELETE FROM auth_ip_blacklist WHERE ip_index = ?", (_IP_INDEX,))
    with db._query_cache_lock:
        db._query_cache.clear()
    return db


def _remote_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _committed_expires(db):
    conn = sqlite3.connect(db.config["path"])
    try:
        row = conn.execute(
            "SELECT expires_at FROM auth_ip_blacklist WHERE ip_index = ?",
            (_IP_INDEX,),
        ).fetchone()
        return None if row is None else row[0]
    finally:
        conn.close()


def _force_stale(db, params, value):
    key = f"one:{_VERDICT_SQL}:{params}"
    db._cache_put(key, value, db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale verdict must be cached"


def test_ip_blocklist_state_reads_are_classified():
    assert _query_reads_ip_blocklist_state(_VERDICT_SQL) is True
    assert _query_reads_ip_blocklist_state(_LIST_SQL) is True
    assert (
        _query_reads_ip_blocklist_state(
            "SELECT ip_index FROM auth_ip_blacklist WHERE ip_index = ?"
        )
        is True
    )
    # Scoping controls: near-miss names and other authz tables stay cacheable
    # (word-boundary matching, fail closed only on over-match).
    assert (
        _query_reads_ip_blocklist_state(
            "SELECT id FROM auth_ip_blacklist_archive WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_ip_blocklist_state("SELECT id FROM auth_users WHERE id = ?")
        is False
    )
    assert (
        _query_reads_ip_blocklist_state("SELECT id FROM srv_bans WHERE id = ?")
        is False
    )
    assert _query_reads_ip_blocklist_state("SELECT 1 AS x") is False


def test_warm_not_blocked_verdict_cannot_mask_sibling_block(clean_ip):
    """An IP blocked on a sibling worker is seen as blocked on next read."""
    db = clean_ip
    warm = db.fetch_one(_VERDICT_SQL, _PARAMS)
    assert warm is None, "IP starts unblocked"

    # This per-instance entry has no cross-worker invalidation path.
    _force_stale(db, _PARAMS, None)

    _remote_write(
        db,
        "INSERT INTO auth_ip_blacklist (ip_index, blocked_at, expires_at) "
        "VALUES (?, ?, ?)",
        (_IP_INDEX, 1, None),
    )
    assert _committed_expires(db) is None, (
        "the sibling block must really be committed (None = no expiry)"
    )
    conn = sqlite3.connect(db.config["path"])
    try:
        present = conn.execute(
            "SELECT COUNT(*) FROM auth_ip_blacklist WHERE ip_index = ?",
            (_IP_INDEX,),
        ).fetchone()[0]
    finally:
        conn.close()
    assert present == 1, "the sibling block row must exist"

    fresh = db.fetch_one(_VERDICT_SQL, _PARAMS)
    assert fresh is not None, "a stale 'not blocked' None masked a sibling block"
    assert fresh["expires_at"] is None


def test_warm_blocked_verdict_cannot_mask_sibling_unblock(clean_ip):
    """An IP unblocked on a sibling worker is seen as unblocked on next read."""
    db = clean_ip
    db.execute(
        "INSERT INTO auth_ip_blacklist (ip_index, blocked_at, expires_at) "
        "VALUES (?, ?, ?)",
        (_IP_INDEX, 1, None),
    )
    with db._query_cache_lock:
        db._query_cache.clear()
    warm = db.fetch_one(_VERDICT_SQL, _PARAMS)
    assert warm is not None and warm["expires_at"] is None, "IP starts blocked"

    _force_stale(db, _PARAMS, warm)

    _remote_write(
        db, "DELETE FROM auth_ip_blacklist WHERE ip_index = ?", (_IP_INDEX,)
    )
    assert _committed_expires(db) is None
    conn = sqlite3.connect(db.config["path"])
    try:
        present = conn.execute(
            "SELECT COUNT(*) FROM auth_ip_blacklist WHERE ip_index = ?",
            (_IP_INDEX,),
        ).fetchone()[0]
    finally:
        conn.close()
    assert present == 0, "the sibling unblock must really be committed"

    fresh = db.fetch_one(_VERDICT_SQL, _PARAMS)
    assert fresh is None, "a stale blocked row masked a sibling-worker unblock"


def test_ip_blocklist_state_read_does_not_populate_query_cache(clean_ip):
    db = clean_ip
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_VERDICT_SQL, _PARAMS)
    key = f"one:{_VERDICT_SQL}:{_PARAMS}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "IP-blocklist authz read must never warm the result cache"
        )
    db.fetch_all(_LIST_SQL, (10, 0))
    with db._query_cache_lock:
        assert f"all:{_LIST_SQL}:(10, 0)" not in db._query_cache

    # A non-auth SELECT remains cacheable -- the fix is scoped, not global.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
