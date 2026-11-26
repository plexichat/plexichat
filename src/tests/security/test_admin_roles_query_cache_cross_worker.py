"""A sibling worker's admin role downgrade must not be masked by our query cache.

``Database.fetch_one`` / ``fetch_all`` memoise SELECT results in a *per-instance*
(in-process) query cache keyed on SQL + params with a ~1s TTL. A write committed
through that same instance clears it, but a role permission edit or role
assignment revocation committed by a sibling worker (another process / another
DB handle) cannot invalidate this worker's private cache.

``_query_reads_auth_state`` bypasses that cache for credential/authorization
tables, but ``admin_roles`` -- which carries the admin's permission payload --
was omitted. Authorization gates read it directly:
``src.core.admin.permissions._can_delegate_role`` uses
``SELECT permissions FROM admin_roles WHERE id = ?`` and
``src.api.media_serving._admin_session_is_authoritative`` uses
``SELECT r.permissions FROM admin_roles r JOIN admin_role_assignments a ...``.
A downgrade committed by a sibling worker left the stale, still-granting
permission payload in this worker's per-instance cache, so a removed scope kept
authorizing on that worker for the rest of the TTL. The fix classifies
``admin_roles`` as auth state so the authoritative row is re-read on every call.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_ROLE_SQL = "SELECT permissions FROM admin_roles WHERE id = ?"
_JOIN_SQL = (
    "SELECT r.permissions FROM admin_roles r "
    "JOIN admin_role_assignments a ON a.role_id = r.id WHERE a.admin_id = ?"
)
_ROLE_CACHE_KEY = f"one:{_ROLE_SQL}:(1,)"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "admin_role.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE admin_roles ("
        "id INTEGER PRIMARY KEY, name TEXT, permissions TEXT NOT NULL DEFAULT '{}', "
        "position INTEGER DEFAULT 0, is_system INTEGER DEFAULT 0)"
    )
    instance.execute(
        "CREATE TABLE admin_role_assignments ("
        "id INTEGER PRIMARY KEY, admin_id INTEGER NOT NULL, role_id INTEGER NOT NULL)"
    )
    instance.execute(
        "INSERT INTO admin_roles (id, name, permissions) VALUES (1, ?, ?)",
        ("victim_role", '{"users.delete": true, "users.read": true}'),
    )
    instance.execute(
        "INSERT INTO admin_role_assignments (id, admin_id, role_id) VALUES (1, 7, 1)"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _authoritative(path: str):
    """Read the downgraded role through an independent (sibling) handle."""
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT permissions FROM admin_roles WHERE id = 1"
        ).fetchone()[0]
    finally:
        conn.close()


def test_admin_role_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_ROLE_SQL) is True
    assert _query_reads_auth_state(_JOIN_SQL) is True
    # Control: the fix is scoped, not a global cache shutdown.
    assert (
        _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False
    )


def test_remote_role_downgrade_is_not_masked_by_warm_query_cache(db):
    """A cached still-granting role row must not survive a sibling-worker downgrade."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_ROLE_SQL, (1,))
    assert warm is not None
    assert '"users.delete": true' in warm["permissions"]

    # Force the exact stale, still-granting row into this worker's per-instance
    # cache, modelling an earlier warm authorization check on this worker. A
    # remote role edit has no handle on this cache and cannot evict it.
    db._cache_put(_ROLE_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _ROLE_CACHE_KEY in db._query_cache, (
            "non-vacuity: stale granting role row must be cached"
        )

    # A sibling worker commits the permission downgrade through its OWN handle.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE admin_roles SET permissions = ? WHERE id = 1",
            ('{"users.read": true}',),
        )
        sibling.commit()
    finally:
        sibling.close()

    assert '"users.delete"' not in _authoritative(db.config["path"])

    # This worker re-checks the role. Before the fix the stale cached row
    # (users.delete = true) is returned and the revoked scope keeps granting.
    fresh = db.fetch_one(_ROLE_SQL, (1,))
    assert fresh is not None
    assert '"users.delete"' not in fresh["permissions"], (
        "stale cached role permissions survived a sibling-worker downgrade"
    )
    assert '"users.read": true' in fresh["permissions"]


def test_admin_role_read_does_not_warm_the_query_cache(db):
    """The fix: admin role authorization reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_ROLE_SQL, (1,))
    with db._query_cache_lock:
        assert _ROLE_CACHE_KEY not in db._query_cache, (
            "admin role authorization read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
