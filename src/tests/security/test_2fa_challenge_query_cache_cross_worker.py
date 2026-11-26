"""A sibling worker's 2FA-challenge consumption must not be masked by our query cache.

``Database.fetch_one`` / ``fetch_all`` memoise SELECT results in a *per-instance*
(in-process) query cache keyed on SQL + params with a ~1s TTL. A write committed
through that same instance clears it, but a challenge consumed by a sibling
worker (another process / another DB handle) cannot invalidate this worker's
private cache.

``_query_reads_auth_state`` bypasses that cache for credential/authorization
tables, but ``auth_2fa_challenges`` -- which carries the single-use ``used`` flag
and the ``attempts`` counter that gate step-up authentication -- was omitted.
``src.core.auth.managers.twofactor.TwoFactorMixin.complete_2fa`` reads it
directly with ``SELECT * FROM auth_2fa_challenges WHERE id = ?``. A worker that
warmed that row before a sibling consumed it kept the stale ``used = 0`` row and
could re-run the authoritative auth gate with a credential that is dead
everywhere else. The fix classifies ``auth_2fa_challenges`` as auth state so the
authoritative row is re-read on every call.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_CHALLENGE_SQL = "SELECT * FROM auth_2fa_challenges WHERE id = ?"
_CACHE_KEY = f"one:{_CHALLENGE_SQL}:(1,)"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "twofa_challenge.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE auth_2fa_challenges ("
        "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, token_hash TEXT NOT NULL, "
        "device_id INTEGER, ip_index TEXT, ip_encrypted TEXT, ua_index TEXT, "
        "ua_encrypted TEXT, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, "
        "used INTEGER DEFAULT 0, attempts INTEGER DEFAULT 0)"
    )
    instance.execute(
        "INSERT INTO auth_2fa_challenges "
        "(id, user_id, token_hash, created_at, expires_at, used, attempts) "
        "VALUES (1, 7, 'hash', 0, 9999999999999, 0, 0)"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _authoritative(path: str) -> int:
    """Read the live ``used`` flag through an independent (sibling) handle."""
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT used FROM auth_2fa_challenges WHERE id = 1"
        ).fetchone()[0]
    finally:
        conn.close()


def test_2fa_challenge_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_CHALLENGE_SQL) is True
    # Control: the fix is scoped, not a global cache shutdown.
    assert (
        _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False
    )


def test_remote_challenge_consumption_is_not_masked_by_warm_query_cache(db):
    """A cached ``used=0`` row must not survive a sibling-worker consumption."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_CHALLENGE_SQL, (1,))
    assert warm is not None
    assert warm["used"] == 0

    # Force the exact stale, still-valid row into this worker's per-instance
    # cache, modelling an earlier warm check on this worker. A remote
    # consumption has no handle on this cache and cannot evict it.
    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale unused challenge row must be cached"
        )

    # A sibling worker consumes the single-use challenge through its OWN handle.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE auth_2fa_challenges SET used = 1, attempts = 0 "
            "WHERE id = 1 AND used = 0"
        )
        sibling.commit()
    finally:
        sibling.close()

    assert _authoritative(db.config["path"]) == 1, (
        "consumption must really be committed"
    )

    # This worker re-checks the challenge. Before the fix the stale cached
    # ``used=0`` row is returned and the consumed challenge is still treated
    # as live by the fast-path authorization gate.
    fresh = db.fetch_one(_CHALLENGE_SQL, (1,))
    assert fresh is not None
    assert fresh["used"] == 1, (
        "stale cached used=0 challenge survived a sibling-worker consumption"
    )


def test_2fa_challenge_read_does_not_warm_the_query_cache(db):
    """The fix: challenge authorization reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_CHALLENGE_SQL, (1,))
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "2FA challenge authorization read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
