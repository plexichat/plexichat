"""A sibling worker's spreadsheet range-permission change must not be masked.

``Database.fetch_all`` memoises SELECT results in a per-instance (in-process)
query cache keyed on SQL + params with a short TTL. A write committed through
the same instance clears it, but a range-permission change committed by a
sibling worker (another process / another DB handle) cannot invalidate it.

``sum_range_permissions.permission`` (``read_only`` / ``editable``) gates cell
mutation and whole-file upload integrity: the read-only bands are resolved via
cacheable ``fetch_all`` reads over ``sum_range_permissions`` alone in
``SumManagerBase`` and ``manager_workbooks._ensure_no_protected_cell_changes``.
``sum_range_permissions`` was absent from ``_AUTH_STATE_TABLES``, so a worker
that warmed an empty (or pre-revoke) verdict before a peer added/revoked a
read-only range kept applying the stale verdict for the rest of the cache TTL.

The fix classifies ``sum_range_permissions`` as auth state so the authoritative
rows are re-read on every gate check. Tests force the stale entry through an
independent sqlite handle and assert the gate verdicts are current.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

WORKBOOK_ID = 8_800_031
SHEET_ID = "sheet-1"
NEW_RANGE_ID = 9_100_001

RANGE_SQL = (
    "SELECT id, sheet_id, row_start, row_end, column_start, column_end, "
    "permission, created_at FROM sum_range_permissions "
    "WHERE workbook_id = ? AND sheet_id = ? AND permission = 'read_only' "
    "ORDER BY row_start, column_start"
)
UPLOAD_GATE_SQL = (
    "SELECT sheet_id, row_start, row_end, column_start, column_end "
    "FROM sum_range_permissions WHERE workbook_id = ? AND permission = 'read_only'"
)
_PARAMS = (WORKBOOK_ID, SHEET_ID)
_RANGE_CACHE_KEY = f"all:{RANGE_SQL}:{_PARAMS}"
_UPLOAD_CACHE_KEY = f"all:{UPLOAD_GATE_SQL}:{(WORKBOOK_ID,)}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "sum_range_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE sum_range_permissions ("
        "id BIGINT PRIMARY KEY, workbook_id BIGINT NOT NULL, sheet_id TEXT NOT NULL, "
        "row_start INTEGER NOT NULL, row_end INTEGER NOT NULL, "
        "column_start INTEGER NOT NULL, column_end INTEGER NOT NULL, "
        "permission TEXT NOT NULL, created_by BIGINT NOT NULL, created_at BIGINT NOT NULL)"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _peer_add_read_only_range(path: str) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "INSERT INTO sum_range_permissions "
            "(id, workbook_id, sheet_id, row_start, row_end, column_start, column_end, "
            "permission, created_by, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, 'read_only', 1, 1)",
            (NEW_RANGE_ID, WORKBOOK_ID, SHEET_ID, 0, 5, 0, 2),
        )
        conn.commit()
    finally:
        conn.close()


def _peer_remove_range(path: str) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute("DELETE FROM sum_range_permissions WHERE id = ?", (NEW_RANGE_ID,))
        conn.commit()
    finally:
        conn.close()


def test_range_permission_gate_reads_are_classified_as_auth_state():
    assert _query_reads_auth_state(RANGE_SQL) is True
    assert _query_reads_auth_state(UPLOAD_GATE_SQL) is True
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_new_read_only_range_not_masked_by_warm_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()
    warm = db.fetch_all(RANGE_SQL, _PARAMS)
    assert warm == []
    db._cache_put(_RANGE_CACHE_KEY, list(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _RANGE_CACHE_KEY in db._query_cache, (
            "non-vacuity: stale empty read-only verdict must be cached"
        )

    _peer_add_read_only_range(db.config["path"])

    fresh = db.fetch_all(RANGE_SQL, _PARAMS)
    assert len(fresh) == 1, (
        "sibling worker's new read-only range was masked by a cached empty verdict"
    )
    assert int(fresh[0]["row_end"]) == 5


def test_sibling_range_revoke_not_masked_by_warm_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()
    db.execute(
        "INSERT INTO sum_range_permissions "
        "(id, workbook_id, sheet_id, row_start, row_end, column_start, column_end, "
        "permission, created_by, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, 'read_only', 1, 1)",
        (NEW_RANGE_ID, WORKBOOK_ID, SHEET_ID, 0, 5, 0, 2),
    )
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_all(RANGE_SQL, _PARAMS)
    assert len(warm) == 1
    db._cache_put(_RANGE_CACHE_KEY, list(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _RANGE_CACHE_KEY in db._query_cache

    _peer_remove_range(db.config["path"])

    fresh = db.fetch_all(RANGE_SQL, _PARAMS)
    assert fresh == [], "sibling worker's range revoke was masked by a cached live row"


def test_range_permission_gate_reads_do_not_warm_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    assert db.fetch_all(RANGE_SQL, _PARAMS) == []
    assert db.fetch_all(UPLOAD_GATE_SQL, (WORKBOOK_ID,)) == []
    with db._query_cache_lock:
        assert _RANGE_CACHE_KEY not in db._query_cache, (
            "sum_range_permissions gate must not warm the result cache"
        )
        assert _UPLOAD_CACHE_KEY not in db._query_cache, (
            "upload-integrity gate must not warm the result cache"
        )

    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
