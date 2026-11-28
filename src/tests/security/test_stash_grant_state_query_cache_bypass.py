"""stash_grants reads must bypass the per-instance query cache.

``StashManagerBase._grant_permissions`` reads

    "SELECT permissions_json, expires_at FROM stash_grants "
    "WHERE item_id = ? AND subject_type = 'user' AND subject_id = ? "
    "AND revoked_at IS NULL"

through ``Database.fetch_one`` and uses the returned row's ``permissions_json``
directly as the view/mutate authorization verdict. ``fetch_one`` memoises that
row in a cache private to one Database instance, with no cross-worker
invalidation. A sibling worker's ``revoke_grant``
(``UPDATE stash_grants SET revoked_at = ?``) cannot clear this instance's
cached live-grant row, so the stale grant kept authorizing access here until
the short TTL expired.

Reads touching ``stash_grants`` now bypass both cache lookup and fill. The
tests force a stale live-grant entry, commit the revoke through an independent
sqlite handle (a sibling worker), and assert the authoritative verdict on the
worker that held the warm cache entry. No sleeps or wall-clock timing.
"""

import sqlite3

import pytest
import utils.config as config
from src.core.database.core import Database
from src.core.database.core.execution import _query_reads_stash_grant_state

pytestmark = [pytest.mark.unit, pytest.mark.security]

_GRANT_SQL = (
    "SELECT permissions_json, expires_at FROM stash_grants "
    "WHERE item_id = ? AND subject_type = 'user' AND subject_id = ? "
    "AND revoked_at IS NULL"
)
_ITEM_ID = 214_001
_USER_ID = 214_002
_GRANT_ID = 214_003
_PARAMS = (_ITEM_ID, str(_USER_ID))


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "sec214_stash_grants.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE stash_grants ("
        "id INTEGER PRIMARY KEY, item_id INTEGER NOT NULL, "
        "subject_type TEXT NOT NULL, subject_id TEXT NOT NULL, "
        "permissions_json TEXT NOT NULL, expires_at INTEGER, "
        "revoked_at INTEGER)"
    )
    instance.execute(
        "INSERT INTO stash_grants "
        "(id, item_id, subject_type, subject_id, permissions_json, expires_at, "
        "revoked_at) VALUES (?, ?, ?, ?, ?, ?, NULL)",
        (_GRANT_ID, _ITEM_ID, "user", str(_USER_ID), '["edit","share"]', None),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _sibling_revoke(db):
    """Revoke through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(
            "UPDATE stash_grants SET revoked_at = ? "
            "WHERE id = ? AND revoked_at IS NULL",
            (1, _GRANT_ID),
        )
        conn.commit()
    finally:
        conn.close()


def _committed_revoked_at(db):
    conn = sqlite3.connect(db.config["path"])
    try:
        return conn.execute(
            "SELECT revoked_at FROM stash_grants WHERE id = ?", (_GRANT_ID,)
        ).fetchone()[0]
    finally:
        conn.close()


def test_stash_grant_reads_are_classified():
    assert _query_reads_stash_grant_state(_GRANT_SQL) is True
    assert (
        _query_reads_stash_grant_state(
            "SELECT permissions_json FROM stash_grants WHERE item_id = ?"
        )
        is True
    )
    # Scoping controls: near-miss names and unrelated authz tables stay
    # cacheable (word-boundary matching, fail closed on over-match only).
    assert (
        _query_reads_stash_grant_state(
            "SELECT 1 FROM stash_grants_archive WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_stash_grant_state(
            "SELECT permissions FROM sum_grants WHERE workbook_id = ?"
        )
        is False
    )
    assert _query_reads_stash_grant_state("SELECT 1 AS x") is False


def test_sibling_revoke_is_not_masked_by_warm_query_cache(db):
    """A revoke committed by a peer worker is visible on the authoritative read."""
    warm = db.fetch_one(_GRANT_SQL, _PARAMS)
    assert warm is not None
    assert "edit" in warm["permissions_json"]

    key = f"one:{_GRANT_SQL}:{_PARAMS}"
    db._cache_put(key, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale live grant must be cached"

    _sibling_revoke(db)
    assert _committed_revoked_at(db) == 1, "the sibling revoke must really be committed"

    fresh = db.fetch_one(_GRANT_SQL, _PARAMS)
    assert fresh is None, "stale live grant survived a sibling-worker revoke"


def test_stash_grant_read_does_not_populate_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_GRANT_SQL, _PARAMS)
    key = f"one:{_GRANT_SQL}:{_PARAMS}"
    with db._query_cache_lock:
        assert key not in db._query_cache, "stash grant authz read must never be cached"

    # A non-auth SELECT remains cacheable -- the fix is scoped, not global.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
