"""A sibling worker's media-file state change must not be masked by our cache.

``Database.fetch_one`` memoises SELECT results in a per-instance (in-process)
query cache keyed on SQL + params with a short TTL. A write committed through
the same instance clears it, but a soft-delete / scan-state change committed by
a sibling worker (another process / another DB handle) cannot invalidate it.

``media_files.deleted`` and ``media_files.scan_status`` gate attachment
serving: media_serving._load_servable_metadata and MediaManager.get_file /
get_file_by_filename resolve the row through cacheable ``fetch_one`` reads.
``media_files`` was absent from ``_AUTH_STATE_TABLES``, so a worker that warmed
a live (deleted = 0, scan_status = 'clean') row before a peer soft-deleted or
quarantined it kept serving that cached row for the rest of the cache TTL.

The fix classifies ``media_files`` as auth state so the authoritative row is
re-read on every access gate. Tests force the stale entry in through an
independent sqlite handle and assert the gate verdicts are current.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

FILE_ID = 7_700_031

FILE_SQL = "SELECT * FROM media_files WHERE id = ? AND deleted = 0"
SCAN_SQL = "SELECT scan_status, deleted FROM media_files WHERE id = ?"
_PARAMS = (FILE_ID,)
_FILE_CACHE_KEY = f"one:{FILE_SQL}:{_PARAMS}"
_SCAN_CACHE_KEY = f"one:{SCAN_SQL}:{_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "media_file_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE media_files ("
        "id INTEGER PRIMARY KEY, filename TEXT, uploaded_by INTEGER, "
        "checksum TEXT, scan_status TEXT DEFAULT 'clean', "
        "deleted INTEGER NOT NULL DEFAULT 0, deleted_at INTEGER)"
    )
    instance.execute(
        "INSERT INTO media_files (id, filename, uploaded_by, scan_status, deleted) "
        "VALUES (?, ?, 1, 'clean', 0)",
        (FILE_ID, "secret.png"),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _peer_soft_delete(path: str) -> None:
    """A sibling worker soft-deletes the media file through its own handle."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "UPDATE media_files SET deleted = 1, deleted_at = 1 WHERE id = ?",
            (FILE_ID,),
        )
        conn.commit()
    finally:
        conn.close()


def _peer_quarantine(path: str) -> None:
    """A sibling scanner worker marks the file infected through its own handle."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "UPDATE media_files SET scan_status = 'infected' WHERE id = ?",
            (FILE_ID,),
        )
        conn.commit()
    finally:
        conn.close()


def test_media_gate_reads_are_classified_as_auth_state():
    assert _query_reads_auth_state(FILE_SQL) is True
    assert _query_reads_auth_state(SCAN_SQL) is True
    # Control: the classification stays scoped to credential/revocation state.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_soft_delete_is_not_masked_by_warm_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(FILE_SQL, _PARAMS)
    assert warm is not None and warm["deleted"] == 0
    db._cache_put(_FILE_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _FILE_CACHE_KEY in db._query_cache, (
            "non-vacuity: stale live media row must be cached"
        )

    _peer_soft_delete(db.config["path"])

    fresh = db.fetch_one(FILE_SQL, _PARAMS)
    assert fresh is None, "stale live media file survived a sibling-worker soft-delete"


def test_sibling_scan_quarantine_is_not_masked_by_warm_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(SCAN_SQL, _PARAMS)
    assert warm is not None
    assert warm["scan_status"] == "clean" and warm["deleted"] == 0
    db._cache_put(_SCAN_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _SCAN_CACHE_KEY in db._query_cache, (
            "non-vacuity: stale clean scan verdict must be cached"
        )

    _peer_quarantine(db.config["path"])

    fresh = db.fetch_one(SCAN_SQL, _PARAMS)
    assert fresh["scan_status"] == "infected", (
        "stale clean scan verdict survived a sibling-worker quarantine"
    )


def test_media_gate_reads_do_not_warm_the_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    assert db.fetch_one(FILE_SQL, _PARAMS) is not None
    assert db.fetch_one(SCAN_SQL, _PARAMS) is not None
    with db._query_cache_lock:
        assert _FILE_CACHE_KEY not in db._query_cache, (
            "media_files access gate must not warm the result cache"
        )
        assert _SCAN_CACHE_KEY not in db._query_cache, (
            "media_files scan gate must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
