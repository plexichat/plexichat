"""A sibling worker's feature-entitlement revoke must not be masked by our query cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a ~1s TTL. A write committed through that
same instance clears it, but a tier downgrade / expiry committed by a sibling
worker (another process / another DB handle) cannot invalidate this worker's
private cache.

``user_features`` carries the authorization state consumed by
``get_user_tier()`` / ``has_feature()``: ``rate_limit_tier`` / ``badges`` gated by
the ``expires_at`` flag. That verdict reads the row directly with a cacheable
``fetch_one("SELECT ... FROM user_features WHERE user_id = ?")``. A worker that
warmed the row before a sibling downgraded/expired it kept the stale premium
tier and kept granting elevated limits and gated features for the cache TTL.
The fix classifies ``user_features`` as auth state so the authoritative row is
re-read on every entitlement check.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

# Exact SQL projection used by features.get_user_features.
_FEATURES_SQL = (
    "SELECT id, user_id, rate_limit_tier, badges,\n"
    "                  granted_by, granted_at, expires_at, notes\n"
    "           FROM user_features WHERE user_id = ?"
)
_USER_ID = 1
_CACHE_KEY = f"one:{_FEATURES_SQL}:{(_USER_ID,)}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "user_features_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE user_features ("
        "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL UNIQUE, "
        "rate_limit_tier TEXT NOT NULL, badges TEXT, granted_by INTEGER, "
        "granted_at INTEGER, expires_at INTEGER, notes TEXT)"
    )
    instance.execute(
        "INSERT INTO user_features "
        "(id, user_id, rate_limit_tier, badges, expires_at) "
        "VALUES (1, 1, 'premium', '[]', 9999999999999)"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _authoritative(path: str) -> str:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT rate_limit_tier FROM user_features WHERE user_id = 1"
        ).fetchone()[0]
    finally:
        conn.close()


def test_user_features_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_FEATURES_SQL) is True
    # Control: the fix is scoped, not a global cache shutdown.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_tier_revoke_is_not_masked_by_warm_query_cache(db):
    """A cached ``premium`` row must not survive a sibling-worker downgrade."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_FEATURES_SQL, (_USER_ID,))
    assert warm is not None
    assert warm["rate_limit_tier"] == "premium"

    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale premium entitlement row must be cached"
        )

    # A sibling worker downgrades the entitlement through its OWN handle.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE user_features SET rate_limit_tier = 'standard' WHERE user_id = 1"
        )
        sibling.commit()
    finally:
        sibling.close()

    assert _authoritative(db.config["path"]) == "standard", (
        "downgrade must really be committed"
    )

    fresh = db.fetch_one(_FEATURES_SQL, (_USER_ID,))
    assert fresh is not None
    assert fresh["rate_limit_tier"] == "standard", (
        "stale cached premium tier survived a sibling-worker entitlement revoke"
    )


def test_user_features_read_does_not_warm_the_query_cache(db):
    """The fix: entitlement reads bypass the per-instance query cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_FEATURES_SQL, (_USER_ID,))
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "user_features read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
