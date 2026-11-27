"""A sibling worker's workbook soft-delete must not be masked by our query cache.

``Database.fetch_one`` memoises SELECT results in a per-instance (in-process)
query cache keyed on SQL + params with a short TTL. A write committed through
the same instance clears it, but a soft-delete committed by a sibling worker
(another process / another DB handle) cannot invalidate it.

``sum_workbooks.deleted`` gates workbook access: SumManagerBase._workbook and
SumManagerSessions._session_for resolve a workbook through cacheable fetch_one
reads that filter ``deleted = 0``. ``sum_workbooks`` was absent from
``_AUTH_STATE_TABLES``, so a worker that warmed a live row before a peer
soft-deleted the workbook (``deleted = 1``) kept serving that cached live row
for the rest of the cache TTL -- a deleted workbook stayed readable/editable
on every other worker.

The fix classifies ``sum_workbooks`` as auth state so the authoritative row is
re-read on every access gate. The tests force the stale entry in through an
independent sqlite handle and assert the deleted workbook no longer resolves.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_WORKBOOK_ID = 7_700_013

_WORKBOOK_SQL = "SELECT * FROM sum_workbooks WHERE id = ? AND deleted = 0"
_PARAMS = (_WORKBOOK_ID,)
_CACHE_KEY = f"one:{_WORKBOOK_SQL}:{_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "sum_workbook_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE sum_workbooks ("
        "id INTEGER PRIMARY KEY, owner_id INTEGER, title TEXT, "
        "scope TEXT DEFAULT 'personal', server_id INTEGER, "
        "current_revision INTEGER DEFAULT 0, blob_revision INTEGER DEFAULT 0, "
        "blob_path TEXT, file_size INTEGER DEFAULT 0, checksum TEXT, "
        "deleted INTEGER NOT NULL DEFAULT 0, "
        "created_at INTEGER, updated_at INTEGER)"
    )
    instance.execute(
        "INSERT INTO sum_workbooks (id, owner_id, title, deleted) "
        "VALUES (?, ?, ?, 0)",
        (_WORKBOOK_ID, 1, "soft-delete-target"),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _peer_soft_delete(path: str) -> None:
    """A sibling worker soft-deletes the workbook through an independent handle."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "UPDATE sum_workbooks SET deleted = 1 WHERE id = ?", (_WORKBOOK_ID,)
        )
        conn.commit()
    finally:
        conn.close()


def test_workbook_gate_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_WORKBOOK_SQL) is True
    # Control: the classification stays scoped to credential/revocation state.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_soft_delete_is_not_masked_by_warm_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_WORKBOOK_SQL, _PARAMS)
    assert warm is not None and warm["deleted"] == 0
    # Force in the stale entry a pre-fix worker would have left behind.
    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale live workbook row must be cached"
        )

    _peer_soft_delete(db.config["path"])

    # Pre-fix this returns the cached live row, so a deleted workbook keeps
    # resolving on this worker for the rest of the cache TTL.
    fresh = db.fetch_one(_WORKBOOK_SQL, _PARAMS)
    assert fresh is None, "stale live workbook survived a sibling-worker soft-delete"


def test_workbook_gate_read_does_not_warm_the_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    assert db.fetch_one(_WORKBOOK_SQL, _PARAMS) is not None
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "sum_workbooks access gate must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
