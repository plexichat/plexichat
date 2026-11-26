"""A sibling worker's passkey-challenge consumption must not be masked by our query cache.

``PasskeyManager.verify_registration`` / ``verify_authentication`` resolve the
single-use ceremony row with ``Database.fetch_one`` on
``auth_passkey_challenges`` and gate progression on ``used = 0``. The query
result cache is keyed on SQL + params, has a ~1s TTL and is strictly per
``Database`` instance (in-process): a challenge consumed by a sibling worker
(another process / another DB handle) cannot invalidate this worker's private
cache. ``auth_passkey_challenges`` was absent from ``_AUTH_STATE_TABLES``, so a
worker that warmed the ``used = 0`` row before a peer consumed it kept treating
a dead, single-use credential as live for the rest of the TTL.

The fix classifies ``auth_passkey_challenges`` as auth state so the authoritative
row is re-read on every verification. The tests force the stale entry in,
consume through an independent sqlite handle, and assert the burned challenge is
denied on the worker that holds the warm cache entry.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

CHALLENGE_ID = "chal-cache-cross-worker"

# Exact SQL projection (and whitespace) used by PasskeyManager.verify_authentication
# / verify_registration for the single-use ceremony challenge.
_CHALLENGE_SQL = (
    "\n            SELECT * FROM auth_passkey_challenges\n"
    "            WHERE challenge_id = ? AND challenge_type = ? AND used = 0\n"
    "            "
)
_PARAMS = (CHALLENGE_ID, "authentication")
_CACHE_KEY = f"one:{_CHALLENGE_SQL}:{_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "passkey_challenge.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE auth_passkey_challenges ("
        "id INTEGER PRIMARY KEY, challenge_id TEXT UNIQUE NOT NULL, "
        "user_id INTEGER, challenge_type TEXT NOT NULL, challenge BLOB NOT NULL, "
        "device_name TEXT, expires_at INTEGER NOT NULL, "
        "used INTEGER DEFAULT 0, created_at INTEGER NOT NULL)"
    )
    instance.execute(
        "INSERT INTO auth_passkey_challenges "
        "(id, challenge_id, user_id, challenge_type, challenge, "
        "expires_at, used, created_at) "
        "VALUES (1, ?, 7, 'authentication', ?, 9999999999999, 0, 0)",
        (CHALLENGE_ID, b"challenge-bytes"),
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
            "SELECT used FROM auth_passkey_challenges WHERE challenge_id = ?",
            (CHALLENGE_ID,),
        ).fetchone()[0]
    finally:
        conn.close()


def test_passkey_challenge_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_CHALLENGE_SQL) is True
    # Control: the fix is scoped, not a global cache shutdown.
    assert (
        _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False
    )


def test_remote_challenge_consumption_is_not_masked_by_warm_query_cache(db):
    """A cached ``used=0`` row must not survive a sibling-worker consumption."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_CHALLENGE_SQL, _PARAMS)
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
            "UPDATE auth_passkey_challenges SET used = 1 "
            "WHERE challenge_id = ? AND used = 0",
            (CHALLENGE_ID,),
        )
        sibling.commit()
    finally:
        sibling.close()

    assert _authoritative(db.config["path"]) == 1, (
        "consumption must really be committed"
    )

    # This worker re-checks the challenge. Before the fix the stale cached
    # ``used=0`` row is returned and the burned ceremony is still treated as
    # live by the authorization gate.
    fresh = db.fetch_one(_CHALLENGE_SQL, _PARAMS)
    assert fresh is None, (
        "stale cached used=0 challenge survived a sibling-worker consumption"
    )


def test_passkey_challenge_read_does_not_warm_the_query_cache(db):
    """The fix: challenge authorization reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_CHALLENGE_SQL, _PARAMS)
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "passkey challenge authorization read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
