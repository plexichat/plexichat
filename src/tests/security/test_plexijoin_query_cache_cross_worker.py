"""A sibling worker's federation-connection deactivation must not be masked by our query cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a ~1s TTL. A write committed through that
same instance clears it, but a status flip committed by a sibling worker (another
process / another DB handle) cannot invalidate this worker's private cache.

``plexijoin_connections`` carries federation credential state: ``shared_key_encrypted``
is the inter-instance bearer key and the ``status`` flag gates outbound federation.
``PlexiJoinManager.get_connection`` reads the row through a cacheable
``fetch_one("SELECT * FROM plexijoin_connections WHERE id = ?")``, and
``send_message`` refuses to emit when ``status != 'active'``. A sibling worker
marking the link ``broken`` (or deleting it) cannot evict this instance's cached
``active`` row, so the dead link kept signing and sending federated messages with
the cached key for the rest of the cache TTL.

The fix classifies ``plexijoin_connections`` as auth state so the authoritative
row is re-read on every federation send. The tests force a stale entry in, flip
the status through an independent sqlite handle, and assert the dead link is
seen as inactive on the worker that held the warm cache entry.
"""

from __future__ import annotations

import asyncio
import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state
from src.core.plexijoin.manager import PlexiJoinManager

pytestmark = [pytest.mark.unit, pytest.mark.security]

_CONN_ID = 992_001
_CONN_SQL = "SELECT * FROM plexijoin_connections WHERE id = ?"
_CONN_PARAMS = (_CONN_ID,)
_CACHE_KEY = f"one:{_CONN_SQL}:{_CONN_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "plexijoin_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE plexijoin_connections ("
        "id INTEGER PRIMARY KEY, remote_instance_id TEXT NOT NULL UNIQUE, "
        "remote_url TEXT NOT NULL, shared_key_encrypted TEXT, "
        "status TEXT NOT NULL DEFAULT 'pending', connected_at INTEGER, "
        "messages_in INTEGER DEFAULT 0, messages_out INTEGER DEFAULT 0, "
        "last_activity INTEGER, note TEXT, created_at INTEGER NOT NULL, "
        "created_by INTEGER NOT NULL)"
    )
    instance.execute(
        "INSERT INTO plexijoin_connections "
        "(id, remote_instance_id, remote_url, shared_key_encrypted, status, "
        "created_at, created_by) "
        "VALUES (?, ?, ?, NULL, 'active', 0, 1)",
        (_CONN_ID, "remote-instance", "https://peer.example"),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _set_status_remotely(db, status: str) -> None:
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE plexijoin_connections SET status = ? WHERE id = ?",
            (status, _CONN_ID),
        )
        sibling.commit()
    finally:
        sibling.close()


def _committed_status(db) -> str:
    conn = sqlite3.connect(db.config["path"])
    try:
        return conn.execute(
            "SELECT status FROM plexijoin_connections WHERE id = ?", (_CONN_ID,)
        ).fetchone()[0]
    finally:
        conn.close()


def test_connection_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_CONN_SQL) is True
    # Scoping control: an unrelated SELECT stays cacheable.
    assert (
        _query_reads_auth_state("SELECT id FROM telemetry_response_times WHERE id = ?")
        is False
    )


def test_sibling_deactivation_is_not_masked_by_warm_query_cache(db):
    """A cached 'active' row must not survive a peer-worker deactivation."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_CONN_SQL, _CONN_PARAMS)
    assert warm is not None
    assert warm["status"] == "active"

    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale active row must be cached"
        )

    _set_status_remotely(db, "broken")
    assert _committed_status(db) == "broken", "deactivation must really be committed"

    fresh = db.fetch_one(_CONN_SQL, _CONN_PARAMS)
    assert fresh is not None
    assert fresh["status"] == "broken", (
        "stale cached active status survived a sibling-worker deactivation"
    )


def test_connection_read_does_not_warm_the_query_cache(db):
    """The fix: federation credential reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_CONN_SQL, _CONN_PARAMS)
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "plexijoin_connections read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache


def test_send_message_gate_is_fresh_after_peer_deactivation(db):
    """End-to-end: the active gate must see the peer's deactivation."""
    with db._query_cache_lock:
        db._query_cache.clear()

    mgr = PlexiJoinManager(db)
    posted = []

    async def _fake_post(remote_url, shared_key, path, payload):
        posted.append((remote_url, path))
        # failure avoids the traffic-log write; we only care whether the gate
        # allowed the signed POST to be attempted.
        return {"success": False, "error": "stub-transport"}

    mgr._post_signed = _fake_post

    # Warm the cache while the link is still active.
    warm = mgr.get_connection(_CONN_ID)
    assert warm is not None and warm["status"] == "active"
    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache

    _set_status_remotely(db, "broken")
    assert _committed_status(db) == "broken"

    result = asyncio.run(mgr.send_message(_CONN_ID, "ping", {"nonce": "n1"}))
    assert posted == [], (
        "stale active status let send_message sign/send to a deactivated link"
    )
    assert result.get("success") is False
