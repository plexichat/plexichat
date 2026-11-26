"""A sibling worker's share-link revocation must not be masked by our query cache.

``stash_share_links`` rows are bearer credentials: ``_resolve_share_link_row``
authenticates a share token with
``fetch_one("SELECT * FROM stash_share_links WHERE token_hash = ?", ...)`` and
denies access only when that row's ``revoked_at`` is set. The query-result cache
is per-Database-instance (in-process) with a ~1s TTL; a revoke committed by a
sibling worker (``UPDATE ... SET revoked_at``) cannot clear this worker's cache.
A cached ``revoked_at IS NULL`` row therefore kept a dead share token granting
metadata/bytes access until the TTL expired.

This mirrors the already-fixed sibling table ``stash_grants``: the fix classifies
``stash_share_links`` as authorization state so the authoritative row is re-read
every call. The tests force the stale entry in, revoke through an independent
sqlite handle, and assert the dead link is no longer observed as live here.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security]

_SHARE_SQL = "SELECT * FROM stash_share_links WHERE token_hash = ?"
_TOKEN_HASH = "a" * 64
_LINK_ID = 991_001
_REVOKED_AT = 999_999


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "share_link_revoke.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE stash_share_links ("
        "id INTEGER PRIMARY KEY, item_id INTEGER NOT NULL, "
        "token_hash TEXT NOT NULL UNIQUE, password_hash TEXT, "
        "permissions_json TEXT NOT NULL DEFAULT '[]', expires_at INTEGER, "
        "revoked_at INTEGER, access_count INTEGER NOT NULL DEFAULT 0, "
        "created_at INTEGER NOT NULL DEFAULT 0)"
    )
    instance.execute(
        "INSERT INTO stash_share_links "
        "(id, item_id, token_hash, permissions_json, revoked_at) "
        "VALUES (?, 1, ?, '[\"view_metadata\", \"download\"]', NULL)",
        (_LINK_ID, _TOKEN_HASH),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _authoritative(path: str):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT revoked_at FROM stash_share_links WHERE id = ?", (_LINK_ID,)
        ).fetchone()[0]
    finally:
        conn.close()


def test_share_link_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_SHARE_SQL) is True
    assert (
        _query_reads_auth_state(
            "SELECT revoked_at, expires_at FROM stash_share_links WHERE id = ?"
        )
        is True
    )
    # Control: an ordinary read remains cacheable -- the fix is scoped, not a
    # global cache shutdown.
    assert (
        _query_reads_auth_state("SELECT id FROM authz_roles WHERE user_id = ?") is False
    )


def test_remote_revocation_is_not_masked_by_warm_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_SHARE_SQL, (_TOKEN_HASH,))
    assert warm is not None
    assert warm["revoked_at"] is None

    cache_key = f"one:{_SHARE_SQL}:{(_TOKEN_HASH,)}"
    db._cache_put(cache_key, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert cache_key in db._query_cache, (
            "non-vacuity: stale live-link row must be cached"
        )

    # A sibling worker revokes through its OWN handle; this worker's
    # per-instance query cache is untouched.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE stash_share_links SET revoked_at = ? "
            "WHERE id = ? AND revoked_at IS NULL",
            (_REVOKED_AT, _LINK_ID),
        )
        sibling.commit()
    finally:
        sibling.close()

    assert _authoritative(db.config["path"]) == _REVOKED_AT, (
        "revoke must really be committed"
    )

    fresh = db.fetch_one(_SHARE_SQL, (_TOKEN_HASH,))
    assert fresh is not None
    assert fresh["revoked_at"] == _REVOKED_AT, (
        "stale cached live share-link row survived a remote revocation"
    )


def test_share_link_read_does_not_warm_the_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_SHARE_SQL, (_TOKEN_HASH,))
    with db._query_cache_lock:
        assert not any("stash_share_links" in key for key in db._query_cache), (
            "share-link authorization read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
