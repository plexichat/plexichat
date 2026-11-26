"""A sibling worker's emergency-override consumption must not be masked by our cache.

``MigrationTracker._peek_emergency_override`` resolves the single-use
``emergency_override_tokens`` row with ``Database.fetch_one`` and gates the
``can_run_irreversible_migration`` authorization verdict on ``used_at IS NULL``.
The query-result cache is keyed on SQL + params, has a ~1s TTL and is strictly
per ``Database`` instance (in-process): a token consumed by a sibling worker
(another process / another DB handle) cannot invalidate this worker's private
cache. ``emergency_override_tokens`` was absent from ``_AUTH_STATE_TABLES``, so
a worker that peeked the unused row before a peer consumed it kept reporting a
burned single-use credential as active for the rest of the TTL.

The fix classifies ``emergency_override_tokens`` as auth state so the
authoritative row is re-read on every gate check.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

TOKEN_HASH = "b" * 64

# Exact SQL projection/whitespace used by MigrationTracker._peek_emergency_override.
_PEEK_SQL = (
    "SELECT token, used_at, expires_at "
    "FROM emergency_override_tokens WHERE token = ?"
)
_PARAMS = (TOKEN_HASH,)
_CACHE_KEY = f"one:{_PEEK_SQL}:{_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "emergency_override.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE emergency_override_tokens ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "token VARCHAR(64) NOT NULL UNIQUE, "
        "created_at TIMESTAMP, expires_at TIMESTAMP NOT NULL, "
        "used_at TIMESTAMP, used_by VARCHAR(255), reason TEXT)"
    )
    instance.execute(
        "INSERT INTO emergency_override_tokens (token, expires_at, used_at) "
        "VALUES (?, '2099-01-01 00:00:00', NULL)",
        (TOKEN_HASH,),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _authoritative_used_at(path: str):
    """Read the live ``used_at`` flag through an independent (sibling) handle."""
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT used_at FROM emergency_override_tokens WHERE token = ?",
            (TOKEN_HASH,),
        ).fetchone()[0]
    finally:
        conn.close()


def test_emergency_override_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_PEEK_SQL) is True
    # Control: the fix is scoped, not a global cache shutdown.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_remote_consumption_is_not_masked_by_warm_query_cache(db):
    """A cached unused token row must not survive a sibling-worker consumption."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_PEEK_SQL, _PARAMS)
    assert warm is not None
    assert warm["used_at"] is None

    # Force the exact stale, still-unused row into this worker's private cache,
    # modelling an earlier gate check on this worker. A remote consumption has
    # no handle on this cache and cannot evict it.
    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, "non-vacuity: stale row must be cached"

    # A sibling worker consumes the single-use token through its OWN handle.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE emergency_override_tokens SET used_at = ?, used_by = ? "
            "WHERE token = ? AND used_at IS NULL",
            ("2026-01-01 00:00:00", "sibling-worker", TOKEN_HASH),
        )
        sibling.commit()
    finally:
        sibling.close()

    assert _authoritative_used_at(db.config["path"]) is not None, (
        "consumption must really be committed"
    )

    # This worker re-checks the token. Before the fix the stale cached unused
    # row is returned, so a burned single-use credential is still reported as
    # active by the authorization gate.
    fresh = db.fetch_one(_PEEK_SQL, _PARAMS)
    assert fresh is not None
    assert fresh["used_at"] is not None, (
        "stale cached unused emergency-override token survived a sibling-worker "
        "consumption"
    )


def test_emergency_override_read_does_not_warm_the_query_cache(db):
    """The fix: override authorization reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_PEEK_SQL, _PARAMS)
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "emergency-override authorization read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
