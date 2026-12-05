"""A sibling worker's server-ban change must not be masked by this worker's cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a short TTL. A write committed through
that same instance clears the cache, but a ban/unban committed by a sibling
worker (another process / another DB handle) cannot invalidate it.

``srv_bans`` carries server-access state: the banned row gates whether a user
may join or remain in a server. ``MemberCrudMixin.add_member`` resolves the ban
through a cacheable

    fetch_one("SELECT 1 FROM srv_bans WHERE server_id = ? AND user_id = ?")

so a worker that warmed a cached banned row before a peer unbanned the user
kept refusing that user's lawful join for the rest of the TTL. ``srv_bans``
was absent from ``_AUTH_STATE_TABLES``, so the authoritative row was not
re-read on the gate check.

The fix classifies ``srv_bans`` as auth state so the authoritative row is
re-read on every gate check. Tests force the stale verdict into this worker's
private cache through the real ``fetch_one`` path and assert the gate verdict
is current after an independent sqlite handle commits the remote change.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.servers]

BAN_SQL = "SELECT 1 FROM srv_bans WHERE server_id = ? AND user_id = ?"
_SERVER_ID = 991_002
_USER_ID = 991_003
_PARAMS = (_SERVER_ID, _USER_ID)
_CACHE_KEY = f"one:{BAN_SQL}:{_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "srv_bans_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE srv_bans ("
        "id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, "
        "user_id INTEGER NOT NULL, banned_by INTEGER NOT NULL, "
        "reason TEXT, created_at INTEGER NOT NULL, "
        "UNIQUE(server_id, user_id))"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _peer_insert_ban(path: str) -> None:
    """Ban through an independent handle, modelling a sibling worker."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "INSERT INTO srv_bans (id, server_id, user_id, banned_by, reason, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (9_910_001, _SERVER_ID, _USER_ID, 7, "peer ban", 1),
        )
        conn.commit()
    finally:
        conn.close()


def _peer_delete_ban(path: str) -> None:
    """Unban through an independent handle, modelling a sibling worker."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "DELETE FROM srv_bans WHERE server_id = ? AND user_id = ?", _PARAMS
        )
        conn.commit()
    finally:
        conn.close()


def _authoritative_ban_exists(path: str) -> bool:
    conn = sqlite3.connect(path)
    try:
        return (
            conn.execute(
                "SELECT 1 FROM srv_bans WHERE server_id = ? AND user_id = ?", _PARAMS
            ).fetchone()
            is not None
        )
    finally:
        conn.close()


def test_srv_bans_gate_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(BAN_SQL) is True
    # Scoping control: an unrelated SELECT stays cacheable.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_ban_is_not_masked_by_warm_query_cache(db):
    """The gate must re-read a peer-worker ban even after an earlier miss."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(BAN_SQL, _PARAMS)
    assert warm is None

    _peer_insert_ban(db.config["path"])
    assert _authoritative_ban_exists(db.config["path"]) is True, (
        "peer ban must really be committed"
    )

    fresh = db.fetch_one(BAN_SQL, _PARAMS)
    assert fresh is not None, "the gate did not see a sibling-worker ban"


def test_sibling_unban_is_not_masked_by_warm_query_cache(db):
    """A cached banned verdict must not survive a peer-worker unban."""
    with db._query_cache_lock:
        db._query_cache.clear()

    _peer_insert_ban(db.config["path"])
    warm = db.fetch_one(BAN_SQL, _PARAMS)
    assert warm is not None
    # Force the authoritative banned row into this worker's private cache,
    # modelling a gate check made before the peer's unban. A peer worker has
    # no handle on this per-instance cache.
    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, "non-vacuity: banned verdict cached"

    _peer_delete_ban(db.config["path"])
    assert _authoritative_ban_exists(db.config["path"]) is False, (
        "peer unban must really be committed"
    )

    # Pre-fix this returns the cached banned row, refusing a lawful join.
    fresh = db.fetch_one(BAN_SQL, _PARAMS)
    assert fresh is None, "stale banned cache survived a sibling-worker unban"


def test_srv_bans_gate_read_does_not_warm_the_query_cache(db):
    """The fix: the ban gate re-reads the row instead of warming its cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(BAN_SQL, _PARAMS)
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "srv_bans gate read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
