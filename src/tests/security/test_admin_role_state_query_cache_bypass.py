"""Admin-role authz state must bypass the per-instance query cache.

``src.core.admin.permissions._get_admin_roles`` reads

    SELECT r.id, r.name, r.description, r.permissions, r.created_at,
           r.created_by, r.is_system
    FROM admin_roles r
    JOIN admin_role_assignments a ON r.id = a.role_id
    WHERE a.admin_id = ?

through ``Database.fetch_all`` and uses the returned permission payloads as the
admin permission verdict (``check_permission`` / ``get_admin_granted_permissions``).
``can_grant_existing_role`` and ``_load_admin_max_position`` similarly read
``admin_roles.permissions`` / ``admin_roles.position`` via ``Database.fetch_one``.

Those reads were memoised in a cache private to one Database instance, keyed
only on SQL + params with a short TTL. A sibling worker (another process /
another sqlite handle) revoking an assignment (``DELETE FROM
admin_role_assignments``) or narrowing a role's permissions cannot invalidate
it, so this worker kept observing the cached permissive rows and the revoked
admin grant kept authorizing until the TTL expired.

Reads touching ``admin_roles`` / ``admin_role_assignments`` now bypass both
cache lookup and fill. The tests force the stale row in, commit the revoke
through an independent sqlite handle (a sibling worker), and assert the fresh
authoritative verdict. No sleeps or wall-clock timing are involved.
"""

import sqlite3

import pytest
import utils.config as config
from src.core.database.core import Database
from src.core.database.core.execution import (
    _query_reads_admin_role_assignment_state,
    _query_reads_admin_role_state,
)

pytestmark = [pytest.mark.unit, pytest.mark.security]

# Exact production SQL from src.core.admin.permissions._get_admin_roles.
_ROLE_SQL = """SELECT r.id, r.name, r.description, r.permissions, r.created_at, r.created_by, r.is_system
            FROM admin_roles r
            JOIN admin_role_assignments a ON r.id = a.role_id
            WHERE a.admin_id = ?"""
_PERM_SQL = "SELECT permissions FROM admin_roles WHERE id = ?"

_ADMIN_ID = 193_001
_ROLE_ID = 193_001

_ROLE_DDL = (
    "id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT, "
    "permissions TEXT NOT NULL, created_at INTEGER NOT NULL, "
    "created_by INTEGER NOT NULL, updated_at INTEGER, "
    "is_system INTEGER NOT NULL DEFAULT 0, position INTEGER NOT NULL DEFAULT 10"
)
_ASSIGN_DDL = (
    "admin_id INTEGER NOT NULL, role_id INTEGER NOT NULL, "
    "assigned_at INTEGER NOT NULL, assigned_by INTEGER NOT NULL, "
    "PRIMARY KEY (admin_id, role_id)"
)

_SUPER = '{"*": true}'


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "sec193_admin_roles.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute("CREATE TABLE admin_roles (" + _ROLE_DDL + ")")
    instance.execute("CREATE TABLE admin_role_assignments (" + _ASSIGN_DDL + ")")
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _remote_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _seed(db, admin_id, role_id, permissions=_SUPER):
    db.execute(
        "INSERT OR REPLACE INTO admin_roles "
        "(id, name, permissions, created_at, created_by) VALUES (?, ?, ?, ?, ?)",
        (role_id, "admin-%d" % role_id, permissions, 0, 1),
    )
    db.execute(
        "INSERT OR REPLACE INTO admin_role_assignments "
        "(admin_id, role_id, assigned_at, assigned_by) VALUES (?, ?, ?, ?)",
        (admin_id, role_id, 0, 1),
    )


def _force_stale_all(db, params, rows):
    key = f"all:{_ROLE_SQL}:{params}"
    db._cache_put(key, [dict(row) for row in rows], db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale grant must be cached"


def _force_stale_one(db, params, value):
    key = f"one:{_PERM_SQL}:{params}"
    db._cache_put(key, dict(value), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale payload must be cached"


def test_admin_role_state_reads_are_classified():
    assert _query_reads_admin_role_state(_ROLE_SQL) is True
    assert _query_reads_admin_role_assignment_state(_ROLE_SQL) is True
    assert _query_reads_admin_role_state(_PERM_SQL) is True
    assert (
        _query_reads_admin_role_state(
            "SELECT position FROM admin_roles WHERE id = ?"
        )
        is True
    )
    # Scoping controls: near-miss names and unrelated authz tables stay
    # cacheable -- table-boundary precise, word-boundary matching.
    assert (
        _query_reads_admin_role_state(
            "SELECT id FROM admin_roles_audit WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_admin_role_assignment_state(
            "SELECT 1 FROM admin_role_assignments_log WHERE admin_id = ?"
        )
        is False
    )
    assert (
        _query_reads_admin_role_state("SELECT permissions FROM srv_roles WHERE id = ?")
        is False
    )
    assert (
        _query_reads_admin_role_state("SELECT id FROM admin_sessions WHERE id = ?")
        is False
    )
    assert _query_reads_admin_role_state("SELECT 1 AS x") is False


def test_warm_admin_role_row_cannot_mask_sibling_assignment_revoke(db):
    """A role revoked on a sibling worker is seen as revoked on next read."""
    params = (_ADMIN_ID,)
    _seed(db, _ADMIN_ID, _ROLE_ID)
    warm = db.fetch_all(_ROLE_SQL, params)
    assert len(warm) == 1 and '"*"' in warm[0]["permissions"]

    # This entry has no cross-worker invalidation path.
    _force_stale_all(db, params, warm)

    _remote_write(
        db,
        "DELETE FROM admin_role_assignments WHERE admin_id = ? AND role_id = ?",
        (_ADMIN_ID, _ROLE_ID),
    )
    conn = sqlite3.connect(db.config["path"])
    try:
        committed = conn.execute(
            "SELECT COUNT(*) FROM admin_role_assignments WHERE admin_id = ?", params
        ).fetchone()[0]
    finally:
        conn.close()
    assert committed == 0, "the sibling role revoke must really be committed"

    fresh = db.fetch_all(_ROLE_SQL, params)
    assert fresh == [], "stale admin grant survived a sibling-worker role revoke"


def test_warm_admin_role_payload_cannot_mask_sibling_permission_narrowing(db):
    """Permission payload narrowed on a sibling worker is seen on next read."""
    params = (_ROLE_ID,)
    _seed(db, _ADMIN_ID, _ROLE_ID)
    warm = db.fetch_one(_PERM_SQL, params)
    assert warm is not None and '"*"' in warm["permissions"]

    _force_stale_one(db, params, warm)

    _remote_write(db, "UPDATE admin_roles SET permissions = ? WHERE id = ?", ("{}", _ROLE_ID))
    conn = sqlite3.connect(db.config["path"])
    try:
        committed = conn.execute(
            "SELECT permissions FROM admin_roles WHERE id = ?", params
        ).fetchone()[0]
    finally:
        conn.close()
    assert committed == "{}", "the sibling permission narrowing must be committed"

    fresh = db.fetch_one(_PERM_SQL, params)
    assert fresh is not None
    assert fresh["permissions"] == "{}", (
        "stale admin permission payload survived a sibling-worker narrowing"
    )


def test_admin_role_state_reads_do_not_populate_query_cache(db):
    params = (_ADMIN_ID + 1,)
    _seed(db, params[0], _ROLE_ID + 1)
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_all(_ROLE_SQL, params)
    key = f"all:{_ROLE_SQL}:{params}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "admin-role authz read must never warm the result cache"
        )

    one_params = (_ROLE_ID + 1,)
    db.fetch_one(_PERM_SQL, one_params)
    one_key = f"one:{_PERM_SQL}:{one_params}"
    with db._query_cache_lock:
        assert one_key not in db._query_cache

    # A non-auth SELECT remains cacheable -- the fix is scoped, not global.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
