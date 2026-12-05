"""A sibling worker's OAuth state consumption must not be masked by our query cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a ~1s TTL. A write committed through that
same instance clears it, but a state consumed by a sibling worker (another
process / another DB handle) cannot invalidate this worker's private cache.

``auth_oauth_states`` carries the single-use ``used`` flag that gates
``OAuthStateManager.verify_state``. That verification reads the state row
directly with a cacheable ``fetch_one("SELECT ... FROM auth_oauth_states WHERE
state_hash = ?")``. A worker that warmed the row before a sibling consumed it
kept the stale ``used = 0`` verdict and kept a burned login-state alive for the
cache TTL (login CSRF / authorization-code interception replay). The fix
classifies ``auth_oauth_states`` as auth state so the authoritative row is
re-read on every verification.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

# Exact SQL projection used by OAuthStateManager.verify_state.
_STATE_SQL = (
    "SELECT id, state_hash, provider, redirect_uri, created_at, expires_at,\n"
    "                      used, nonce_hash, pkce_challenge, ip_address,\n"
    "                      COALESCE(cookie_issued, 0) AS cookie_issued\n"
    "               FROM auth_oauth_states WHERE state_hash = ?"
)
_STATE_HASH = "state-hash"
_CACHE_KEY = f"one:{_STATE_SQL}:{(_STATE_HASH,)}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "oauth_state_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE auth_oauth_states ("
        "id INTEGER PRIMARY KEY, state_hash TEXT NOT NULL UNIQUE, "
        "provider TEXT NOT NULL, redirect_uri TEXT NOT NULL, "
        "created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, "
        "used INTEGER DEFAULT 0, nonce_hash TEXT, pkce_challenge TEXT, "
        "ip_address TEXT, cookie_issued INTEGER DEFAULT 0)"
    )
    instance.execute(
        "INSERT INTO auth_oauth_states "
        "(id, state_hash, provider, redirect_uri, created_at, expires_at, used) "
        "VALUES (1, 'state-hash', 'google', 'https://client.test/cb', 0, "
        "9999999999999, 0)"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _authoritative(path: str) -> int:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT used FROM auth_oauth_states WHERE id = 1"
        ).fetchone()[0]
    finally:
        conn.close()


def test_oauth_state_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_STATE_SQL) is True
    # Control: the fix is scoped, not a global cache shutdown.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_state_consumption_is_not_masked_by_warm_query_cache(db):
    """A cached ``used=0`` row must not survive a sibling-worker consumption."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_STATE_SQL, (_STATE_HASH,))
    assert warm is not None
    assert warm["used"] == 0

    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale unused state row must be cached"
        )

    # A sibling worker consumes the single-use state through its OWN handle.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE auth_oauth_states SET used = 1 WHERE id = 1 AND used = 0"
        )
        sibling.commit()
    finally:
        sibling.close()

    assert _authoritative(db.config["path"]) == 1, (
        "consumption must really be committed"
    )

    fresh = db.fetch_one(_STATE_SQL, (_STATE_HASH,))
    assert fresh is not None
    assert fresh["used"] == 1, (
        "stale cached used=0 OAuth state survived a sibling-worker consumption"
    )


def test_oauth_state_read_does_not_warm_the_query_cache(db):
    """The fix: state authorization reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_STATE_SQL, (_STATE_HASH,))
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "OAuth state read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
