"""A sibling worker's PlexiSum workbook-grant revoke must not be masked by our cache.

``Database.fetch_all`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params, with a ~1s TTL. Writes committed through that
same instance clear the cache, but a revoke committed by a sibling worker (another
process / another DB handle) has no handle on this cache and cannot invalidate it.

``SumManagerBase._grant_permissions`` resolves a viewer's live workbook grants with
``fetch_all("SELECT permissions FROM sum_grants WHERE workbook_id = ? AND
subject_id = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
(workbook_id, user_id, now))``. The decoded permission set is consumed directly by
``_authorize`` / ``_viewer_permissions`` to grant view/edit access, and the same
table feeds the realtime authorized-viewer audience through ``_authorized_user_ids``.
A worker that warmed the row before a sibling revoked it (``revoked_at`` set) kept
believing the grant was live for the rest of the TTL.

The fix classifies ``sum_grants`` as authorization state so the authoritative rows
are re-read on every check. The tests force the stale entry in, revoke through an
independent sqlite handle, and assert the dead grant is denied on the worker that
held the warm cache entry.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state
from src.core.suite.sum.manager_base import SumManagerBase

pytestmark = [pytest.mark.unit, pytest.mark.security]

_WORKBOOK_ID = 991_001
_SUBJECT_ID = 991_002
_GRANT_ID = 991_003
_NOW = 1_700_000_000_000

_GRANT_SQL = (
    "SELECT permissions FROM sum_grants WHERE workbook_id = ? AND subject_id = ? "
    "AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)"
)
_GRANT_PARAMS = (_WORKBOOK_ID, _SUBJECT_ID, _NOW)
_CACHE_KEY = f"all:{_GRANT_SQL}:{_GRANT_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "sum_grant_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    # _grant_permissions appends GRANT_ISSUER_ACTIVE_SQL, which re-checks the
    # grant issuer in auth_users. The isolated fixture only needs the columns
    # that subquery reads; a live issuer row keeps the grant authoritative.
    instance.execute(
        "CREATE TABLE auth_users ("
        "id INTEGER PRIMARY KEY, account_locked INTEGER DEFAULT 0, "
        "deletion_status TEXT DEFAULT 'active')"
    )
    instance.execute(
        "INSERT INTO auth_users (id, account_locked, deletion_status) "
        "VALUES (1, 0, 'active')"
    )
    instance.execute(
        "CREATE TABLE sum_grants ("
        "id INTEGER PRIMARY KEY, workbook_id INTEGER NOT NULL, "
        "subject_id INTEGER NOT NULL, permissions TEXT NOT NULL, "
        "expires_at INTEGER, revoked_at INTEGER, created_by INTEGER NOT NULL, "
        "created_at INTEGER NOT NULL)"
    )
    instance.execute(
        "INSERT INTO sum_grants "
        "(id, workbook_id, subject_id, permissions, expires_at, revoked_at, "
        "created_by, created_at) "
        'VALUES (?, ?, ?, \'["view", "edit"]\', NULL, NULL, 1, 0)',
        (_GRANT_ID, _WORKBOOK_ID, _SUBJECT_ID),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


@pytest.fixture
def clock(monkeypatch):
    class _Clock:
        @staticmethod
        def time():
            return _NOW / 1000

    monkeypatch.setattr("src.core.suite.sum.manager_base.time", _Clock)


def _revoke_remotely(db):
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE sum_grants SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (999_999, _GRANT_ID),
        )
        sibling.commit()
    finally:
        sibling.close()


def _committed_revoked_at(db):
    conn = sqlite3.connect(db.config["path"])
    try:
        return conn.execute(
            "SELECT revoked_at FROM sum_grants WHERE id = ?", (_GRANT_ID,)
        ).fetchone()[0]
    finally:
        conn.close()


def _probe(db):
    mgr = SumManagerBase.__new__(SumManagerBase)
    mgr._db = db
    return mgr


def test_workbook_grant_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_GRANT_SQL) is True
    # Control: the classification stays scoped to authorization state.
    assert (
        _query_reads_auth_state("SELECT id FROM authz_roles WHERE user_id = ?") is False
    )


def test_sibling_revoke_is_not_masked_by_warm_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_all(_GRANT_SQL, _GRANT_PARAMS)
    assert warm and "edit" in warm[0]["permissions"]

    # Force in the stale entry a warm read (or a pre-fix worker) left behind.
    # Grant reads no longer populate this cache after the fix, but an entry
    # created before the fix must never be served.
    db._cache_put(_CACHE_KEY, list(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, "non-vacuity: stale grant must be cached"

    _revoke_remotely(db)
    assert _committed_revoked_at(db) is not None, "revoke must really be committed"

    fresh = db.fetch_all(_GRANT_SQL, _GRANT_PARAMS)
    assert fresh == [], (
        "stale revoked_at IS NULL workbook grant survived a remote revoke"
    )


def test_revoked_grant_denies_workbook_access_despite_warm_cache(db, clock):
    mgr = _probe(db)
    assert mgr._has_grant(_WORKBOOK_ID, _SUBJECT_ID, "edit") is True

    warm = db.fetch_all(_GRANT_SQL, _GRANT_PARAMS)
    db._cache_put(_CACHE_KEY, list(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, "non-vacuity: stale grant must be cached"

    _revoke_remotely(db)
    assert _committed_revoked_at(db) is not None
    assert mgr._grant_permissions(_WORKBOOK_ID, _SUBJECT_ID) == frozenset(), (
        "stale cached workbook grant kept granting edit/view after a remote revoke"
    )
