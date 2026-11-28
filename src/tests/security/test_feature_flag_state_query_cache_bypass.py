"""Per-user feature-flag/tier authz state must bypass the query cache.

``src.core.features.get_user_features`` reads

    "SELECT id, user_id, rate_limit_tier, badges, granted_by, granted_at, "
    "expires_at, notes FROM user_features WHERE user_id = ?"

through ``Database.fetch_one`` and feeds ``get_user_tier`` (rate-limit /
quota tier) and ``has_feature`` (capability flags such as ``can_voice``).
``fetch_one`` memoised that row in a cache private to one Database instance,
keyed only on SQL + params with a short TTL. An admin tier revoke / flag
withdrawal committed by a sibling worker (another process / another sqlite
handle) cannot invalidate it, so this worker kept observing the cached
permissive row and the revoked grant kept authorizing until the TTL expired.

Reads touching ``user_features`` now bypass both cache lookup and fill. The
test forces the stale row in, commits the revoke through an independent sqlite
handle (a sibling worker), and asserts the fresh authoritative verdict. No
sleeps or wall-clock timing are involved.
"""

import sqlite3

import pytest
import utils.config as config
from src.core.database.core import Database
from src.core.database.core.execution import _query_reads_feature_state

pytestmark = [pytest.mark.unit, pytest.mark.security]

_FEATURE_SQL = (
    "SELECT id, user_id, rate_limit_tier, badges, granted_by, granted_at, "
    "expires_at, notes FROM user_features WHERE user_id = ?"
)
_USER_ID = 151_014
_FEATURE_ID = 151_014

_ROW = (
    "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL UNIQUE, "
    "rate_limit_tier TEXT DEFAULT 'standard', badges TEXT DEFAULT '[]', "
    "granted_by INTEGER, granted_at INTEGER, expires_at INTEGER, notes TEXT"
)


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "sec151_features.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute("CREATE TABLE user_features (" + _ROW + ")")
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _remote_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _force_stale(db, params, row):
    key = f"one:{_FEATURE_SQL}:{params}"
    db._cache_put(key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale grant must be cached"


def _seed(db, feature_id, user_id, tier):
    db.execute(
        "INSERT OR REPLACE INTO user_features "
        "(id, user_id, rate_limit_tier, badges, granted_by, granted_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (feature_id, user_id, tier, "[]", 1, 0, None),
    )


def test_feature_state_reads_are_classified():
    assert _query_reads_feature_state(_FEATURE_SQL) is True
    assert (
        _query_reads_feature_state(
            "SELECT rate_limit_tier FROM user_features WHERE user_id = ?"
        )
        is True
    )
    # Scoping controls: near-miss names and unrelated authz tables stay
    # cacheable -- table-boundary precise, word-boundary matching.
    assert (
        _query_reads_feature_state(
            "SELECT id FROM user_features_audit WHERE user_id = ?"
        )
        is False
    )
    assert (
        _query_reads_feature_state(
            "SELECT id FROM user_feature_usage WHERE user_id = ?"
        )
        is False
    )
    assert (
        _query_reads_feature_state("SELECT id FROM auth_users WHERE id = ?") is False
    )
    assert _query_reads_feature_state("SELECT 1 AS x") is False


def test_warm_feature_row_cannot_mask_sibling_revoke(db):
    """A tier revoked on a sibling worker is seen as revoked on next read."""
    params = (_USER_ID,)
    _seed(db, _FEATURE_ID, _USER_ID, "premium")
    warm = db.fetch_one(_FEATURE_SQL, params)
    assert warm is not None and warm["rate_limit_tier"] == "premium"

    # This entry has no cross-worker invalidation path.
    _force_stale(db, params, warm)

    _remote_write(
        db,
        "UPDATE user_features SET rate_limit_tier = ? WHERE user_id = ?",
        ("standard", _USER_ID),
    )
    conn = sqlite3.connect(db.config["path"])
    try:
        committed = conn.execute(
            "SELECT rate_limit_tier FROM user_features WHERE user_id = ?", params
        ).fetchone()[0]
    finally:
        conn.close()
    assert committed == "standard", "the sibling revoke must really be committed"

    fresh = db.fetch_one(_FEATURE_SQL, params)
    assert fresh is not None
    assert fresh["rate_limit_tier"] == "standard", (
        "stale premium grant survived a sibling-worker revoke"
    )


def test_feature_state_read_does_not_populate_query_cache(db):
    params = (_USER_ID + 1,)
    _seed(db, _FEATURE_ID + 1, params[0], "premium")
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_FEATURE_SQL, params)
    key = f"one:{_FEATURE_SQL}:{params}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "feature-flag authz read must never warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not global.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
