"""A sibling worker's API-token scope change must not be masked by our cache.

``Database.fetch_all`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params. A write through that same instance clears it,
but a scope add/remove committed by a sibling worker (another process / another
DB handle) cannot invalidate this worker's private cache.

``_query_reads_auth_state`` bypasses that cache for credential/authorization
tables, but ``auth_api_access_token_scopes`` -- the token's IP/CIDR network
allow-list -- was omitted. It is read by ``list_api_access_token_scopes`` via
``fetch_all``. That method is not merely cosmetic: it is the authoritative
re-read in ``_api_token_verdict_still_authoritative``, which exists precisely
so a peer worker tightening ``scope_mode`` or adding an IP/CIDR scope cannot
leave a warm ``authentic=True`` verdict granting the old (looser) network
access. Because the re-read went through the per-instance query cache, a
remotely tightened scope stayed invisible until the TTL expired. The fix
classifies ``auth_api_access_token_scopes`` as auth state so the authoritative
scope rows are re-read on every call.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.auth.managers.api_token import ApiTokenMixin
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_SCOPES_SQL = (
    "SELECT * FROM auth_api_access_token_scopes "
    "WHERE token_id = ? ORDER BY created_at ASC"
)
_OLD_SCOPE = "203.0.113.7"
_NEW_SCOPE = "198.51.100.0/24"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "api_token_scopes.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE auth_api_access_token_scopes ("
        "id INTEGER PRIMARY KEY, token_id INTEGER NOT NULL, "
        "scope_type TEXT NOT NULL, value TEXT NOT NULL, "
        "created_by INTEGER, created_at INTEGER)"
    )
    instance.execute(
        "INSERT INTO auth_api_access_token_scopes VALUES (1, 1, 'ip', ?, NULL, 1)",
        (_OLD_SCOPE,),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _mgr(db):
    manager = ApiTokenMixin.__new__(ApiTokenMixin)
    manager._db = db
    return manager


def _authoritative(path: str) -> str:
    """Read the peer worker's scope value through an independent handle."""
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT value FROM auth_api_access_token_scopes WHERE id = 1"
        ).fetchone()[0]
    finally:
        conn.close()


def test_api_token_scope_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_SCOPES_SQL) is True
    assert (
        _query_reads_auth_state(
            "SELECT * FROM auth_api_access_token_scopes WHERE token_id = ?"
        )
        is True
    )
    # Control: the fix is scoped, not a global cache shutdown.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_remote_scope_tightening_is_not_masked_by_warm_query_cache(db):
    """A cached old scope row must not survive a sibling-worker tightening."""
    manager = _mgr(db)
    with db._query_cache_lock:
        db._query_cache.clear()

    # Capture the exact SQL/params the manager uses, then force a stale,
    # still-permissive scope row into this worker's per-instance cache. This
    # works whether or not the read itself warms the cache (the fix makes it
    # bypass), so the stale row is genuine in both states.
    captured = {}
    real_fetch_all = db.fetch_all

    def spy(query, params=None):
        captured["sql"] = query
        captured["params"] = params
        return real_fetch_all(query, params)

    db.fetch_all = spy
    try:
        warm = manager.list_api_access_token_scopes(1)
    finally:
        db.fetch_all = real_fetch_all
    assert warm and warm[0]["value"] == _OLD_SCOPE

    scope_key = f"all:{captured['sql']}:{captured['params']}"
    db._cache_put(
        scope_key,
        [
            {
                "id": 1,
                "token_id": 1,
                "scope_type": "ip",
                "value": _OLD_SCOPE,
                "created_by": None,
                "created_at": 1,
            }
        ],
        db._query_cache_ttl,
    )
    with db._query_cache_lock:
        assert scope_key in db._query_cache, (
            "non-vacuity: stale permissive scope row must be cached"
        )

    # A sibling worker tightens the network policy through its OWN handle;
    # this worker's per-instance query cache is untouched.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE auth_api_access_token_scopes SET value = ? WHERE id = 1",
            (_NEW_SCOPE,),
        )
        sibling.commit()
    finally:
        sibling.close()

    assert _authoritative(db.config["path"]) == _NEW_SCOPE

    # This worker re-checks the scope (exactly what the verdict recheck does).
    # Before the fix the cached old scope is returned and the warm verdict
    # keeps granting from a network the admin just disallowed.
    fresh = manager.list_api_access_token_scopes(1)
    assert fresh[0]["value"] == _NEW_SCOPE, (
        "stale cached API-token scope survived a sibling-worker tightening"
    )


def test_api_token_scope_read_does_not_warm_the_query_cache(db):
    """The fix: scope authorization reads bypass the per-instance cache."""
    manager = _mgr(db)
    with db._query_cache_lock:
        db._query_cache.clear()

    manager.list_api_access_token_scopes(1)
    with db._query_cache_lock:
        assert not any(
            "auth_api_access_token_scopes" in key for key in db._query_cache
        ), "API-token scope authorization read must not warm the result cache"

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
