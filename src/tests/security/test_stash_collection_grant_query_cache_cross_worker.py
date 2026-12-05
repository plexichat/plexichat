"""A sibling worker's collection-grant revoke must not be masked by our query cache.

``Database.fetch_all`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed only on SQL + params, with a ~1s TTL. Writes committed through
that same instance clear the cache, but a revoke committed by a sibling worker
(another process / another DB handle) has no handle on this cache and cannot
invalidate it.

``StashManagerBase._collection_grant_permissions`` resolves an inherited
collection share grant with ``fetch_all(
    "SELECT collection_id, permissions_json, expires_at FROM stash_collection_grants "
    "WHERE collection_id IN (...) AND subject_id = ? AND revoked_at IS NULL", ...)``.
The SQL and params are stable (expiry is compared in Python against a fresh
clock), so the read was served from the per-instance query cache. A sibling
worker revoking the grant through its own Database instance updates
``stash_collection_grants.revoked_at`` but cannot clear this worker's cache:
the revoked grant kept granting inherited edit/share access here until the
cache TTL expired.

The fix classifies ``stash_collection_grants`` as authorization state so the
grant rows are re-read from the source of truth on every check. The tests force
the stale entry in, revoke through an independent sqlite handle, and assert the
dead grant is denied on the worker that held the warm cache entry.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state
from src.core.suite.stash.stash_manager_base import StashManagerBase

pytestmark = [pytest.mark.unit, pytest.mark.security]

_COLLECTION_ID = 982_001
_SUBJECT_ID = "982002"
_GRANT_ID = 982_003

_GRANT_SQL = (
    "SELECT collection_id, permissions_json, expires_at "
    "FROM stash_collection_grants "
    "WHERE collection_id IN (?) AND subject_id = ? AND revoked_at IS NULL"
)
_GRANT_PARAMS = (_COLLECTION_ID, _SUBJECT_ID)
_CACHE_KEY = f"all:{_GRANT_SQL}:{_GRANT_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "stash_collection_grant.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    # _collection_grant_permissions appends GRANT_ISSUER_ACTIVE_SQL and
    # GRANT_SUBJECT_ACTIVE_SQL, which re-check the issuer and the grantee in
    # auth_users. The isolated fixture only needs the columns those subqueries
    # read; live rows keep the collection grant authoritative.
    instance.execute(
        "CREATE TABLE auth_users ("
        "id INTEGER PRIMARY KEY, account_locked INTEGER DEFAULT 0, "
        "deletion_status TEXT DEFAULT 'active')"
    )
    instance.execute(
        "INSERT INTO auth_users (id, account_locked, deletion_status) "
        "VALUES (?, 0, 'active'), (?, 0, 'active')",
        (1, int(_SUBJECT_ID)),
    )
    instance.execute(
        "CREATE TABLE stash_collection_grants ("
        "id INTEGER PRIMARY KEY, collection_id INTEGER NOT NULL, "
        "subject_id TEXT NOT NULL, permissions_json TEXT NOT NULL DEFAULT '[]', "
        "expires_at INTEGER, revoked_at INTEGER, created_by INTEGER NOT NULL, "
        "created_at INTEGER NOT NULL)"
    )
    instance.execute(
        "CREATE TABLE stash_collections ("
        "id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL, name TEXT NOT NULL, "
        "server_id INTEGER, parent_id INTEGER, created_at INTEGER NOT NULL, "
        "updated_at INTEGER NOT NULL)"
    )
    instance.execute(
        "INSERT INTO stash_collections "
        "(id, owner_id, name, created_at, updated_at) VALUES (?, 1, 'shared', 0, 0)",
        (_COLLECTION_ID,),
    )
    instance.execute(
        "INSERT INTO stash_collection_grants "
        "(id, collection_id, subject_id, permissions_json, expires_at, revoked_at, "
        "created_by, created_at) "
        'VALUES (?, ?, ?, \'["edit", "share"]\', NULL, NULL, 1, 0)',
        (_GRANT_ID, _COLLECTION_ID, _SUBJECT_ID),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _revoke_remotely(db):
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE stash_collection_grants SET revoked_at = ? "
            "WHERE id = ? AND revoked_at IS NULL",
            (999_999, _GRANT_ID),
        )
        sibling.commit()
    finally:
        sibling.close()


def _committed_revoked_at(db):
    conn = sqlite3.connect(db.config["path"])
    try:
        return conn.execute(
            "SELECT revoked_at FROM stash_collection_grants WHERE id = ?",
            (_GRANT_ID,),
        ).fetchone()[0]
    finally:
        conn.close()


def _probe(db):
    mgr = StashManagerBase.__new__(StashManagerBase)
    mgr._db = db
    return mgr


def test_collection_grant_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_GRANT_SQL) is True
    # Control: the classification stays scoped to credential/authorization state.
    assert (
        _query_reads_auth_state("SELECT id FROM authz_roles WHERE user_id = ?") is False
    )


def test_sibling_revoke_is_not_masked_by_warm_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_all(_GRANT_SQL, _GRANT_PARAMS)
    assert warm and warm[0]["permissions_json"] == '["edit", "share"]'

    db._cache_put(_CACHE_KEY, list(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, "non-vacuity: stale grant must be cached"

    _revoke_remotely(db)
    assert _committed_revoked_at(db) is not None, "revoke must really be committed"

    fresh = db.fetch_all(_GRANT_SQL, _GRANT_PARAMS)
    assert fresh == [], (
        "stale revoked_at IS NULL collection grant survived a remote revoke"
    )


def test_revoked_collection_grant_denies_inherited_access_despite_warm_cache(db):
    mgr = _probe(db)
    item = {"id": _COLLECTION_ID, "collection_id": _COLLECTION_ID}
    assert mgr._collection_granted(item, 982002, "edit") is True

    warm = db.fetch_all(_GRANT_SQL, _GRANT_PARAMS)
    db._cache_put(_CACHE_KEY, list(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, "non-vacuity: stale grant must be cached"

    _revoke_remotely(db)
    assert _committed_revoked_at(db) is not None
    assert mgr._collection_granted(item, 982002, "edit") is False
