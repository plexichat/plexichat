"""A sibling worker's OAuth authorization-code consumption must not be masked by our cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a ~1s TTL. A write committed through that
same instance clears it, but a code consumed by a sibling worker (another process
/ another DB handle) cannot invalidate this worker's private cache.

``app_oauth_codes`` carries the single-use ``used`` flag that gates
``OAuth2Flow.exchange_code``. That exchange reads the code row directly with a
cacheable ``fetch_one("SELECT ... FROM app_oauth_codes WHERE id = ?")``. A worker
that warmed the row before a sibling consumed it kept the stale ``used = 0``
verdict and could drive a burned authorization code through the exchange. The
fix classifies ``app_oauth_codes`` as auth state so the authoritative row is
re-read on every exchange.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_CODE_SQL = (
    "SELECT id, application_id, user_id, code_hash, redirect_uri, scopes, "
    "expires_at, used, code_challenge, code_challenge_method "
    "FROM app_oauth_codes WHERE id = ?"
)
_CACHE_KEY = f"one:{_CODE_SQL}:(1,)"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "oauth_code_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE app_oauth_codes ("
        "id INTEGER PRIMARY KEY, application_id INTEGER NOT NULL, "
        "user_id INTEGER NOT NULL, code_hash TEXT NOT NULL, "
        "redirect_uri TEXT NOT NULL, scopes TEXT NOT NULL DEFAULT '[]', "
        "expires_at INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0, "
        "code_challenge TEXT, code_challenge_method TEXT)"
    )
    instance.execute(
        "INSERT INTO app_oauth_codes "
        "(id, application_id, user_id, code_hash, redirect_uri, scopes, "
        "expires_at, used) "
        "VALUES (1, 5, 7, 'hash', 'https://client.test/cb', '[]', "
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
            "SELECT used FROM app_oauth_codes WHERE id = 1"
        ).fetchone()[0]
    finally:
        conn.close()


def test_oauth_code_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_CODE_SQL) is True
    # Control: the fix is scoped, not a global cache shutdown.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_code_consumption_is_not_masked_by_warm_query_cache(db):
    """A cached ``used=0`` row must not survive a sibling-worker consumption."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_CODE_SQL, (1,))
    assert warm is not None
    assert warm["used"] == 0

    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale unused code row must be cached"
        )

    # A sibling worker consumes the single-use code through its OWN handle.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE app_oauth_codes SET used = 1 WHERE id = 1 AND used = 0"
        )
        sibling.commit()
    finally:
        sibling.close()

    assert _authoritative(db.config["path"]) == 1, (
        "consumption must really be committed"
    )

    fresh = db.fetch_one(_CODE_SQL, (1,))
    assert fresh is not None
    assert fresh["used"] == 1, (
        "stale cached used=0 authorization code survived a sibling-worker consumption"
    )


def test_oauth_code_read_does_not_warm_the_query_cache(db):
    """The fix: code authorization reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_CODE_SQL, (1,))
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "authorization-code read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
