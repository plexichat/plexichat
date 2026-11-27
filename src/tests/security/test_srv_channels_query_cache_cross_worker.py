"""A sibling worker's channel deletion must not be masked by this worker's cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a ~1s TTL. A write committed through that
same instance clears it, but a deletion committed by a sibling worker (another
process / another DB handle) cannot invalidate it.

``srv_channels`` carries server resource-access state: the ``deleted`` flag
gates whether a channel resolves at all. ``ServersManager.get_channel`` reads
the authoritative row through a cacheable

    fetch_one("SELECT * FROM srv_channels WHERE id = ? AND deleted = 0")

so a worker that warmed a live (deleted=0) channel before a peer deleted it
kept handing out that channel -- and the channel-scoped permission verdicts
built from it -- for the rest of the cache TTL. The fix classifies
``srv_channels`` as auth state so the row is re-read on every gate check.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.servers]

_CHANNEL_ID = 991_002
_CHANNEL_SQL = "SELECT * FROM srv_channels WHERE id = ? AND deleted = 0"
_PARAMS = (_CHANNEL_ID,)
_CACHE_KEY = f"one:{_CHANNEL_SQL}:{_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "srv_channels_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE srv_channels ("
        "id INTEGER PRIMARY KEY, server_id INTEGER, name TEXT, "
        "conversation_id INTEGER, deleted INTEGER DEFAULT 0)"
    )
    instance.execute(
        "INSERT INTO srv_channels (id, server_id, name, conversation_id, deleted) "
        "VALUES (?, ?, ?, ?, 0)",
        (_CHANNEL_ID, 42, "general", 991_003),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _remote_delete(path: str) -> None:
    """Delete the channel through an independent handle (a sibling worker)."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "UPDATE srv_channels SET deleted = 1 WHERE id = ?", (_CHANNEL_ID,)
        )
        conn.commit()
    finally:
        conn.close()


def _authoritative_deleted(path: str) -> int:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT deleted FROM srv_channels WHERE id = ?", (_CHANNEL_ID,)
        ).fetchone()[0]
    finally:
        conn.close()


def test_srv_channels_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_CHANNEL_SQL) is True
    # Scoping control: an unrelated SELECT stays cacheable.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_channel_deletion_is_not_masked_by_warm_query_cache(db):
    """A cached live channel must not survive a peer-worker deletion."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_CHANNEL_SQL, _PARAMS)
    assert warm is not None
    assert warm["deleted"] == 0

    # Force the exact stale live row into this worker's private cache, modelling
    # an earlier gate check. A peer deletion has no handle on this cache.
    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale live channel row must be cached"
        )

    _remote_delete(db.config["path"])
    assert _authoritative_deleted(db.config["path"]) == 1, (
        "channel deletion must really be committed"
    )

    # Before the fix this returns the cached deleted=0 row, so a removed channel
    # keeps granting channel-scoped access for the cache TTL.
    fresh = db.fetch_one(_CHANNEL_SQL, _PARAMS)
    assert fresh is None, (
        "stale cached live channel survived a sibling-worker deletion"
    )


def test_srv_channels_read_does_not_warm_the_query_cache(db):
    """The fix: channel authorization reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_CHANNEL_SQL, _PARAMS)
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "srv_channels authorization read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
