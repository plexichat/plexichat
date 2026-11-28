"""A sibling worker's role revoke must not be masked by this worker's query cache.

``Database.fetch_all`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a ~1s TTL. A write committed through that
same instance clears it, but a role deletion / permission downgrade committed by
a sibling worker (another process / another DB handle) cannot invalidate it.

``srv_roles`` carries server authorization state: the ``permissions`` payload
grants granular actions (and the ``administrator`` flag grants a blanket automod
exemption), gated by the ``deleted`` flag. ``ExemptionMixin._is_exempt`` reads it
with a cacheable

    fetch_all("SELECT permissions FROM srv_roles WHERE id IN (...) AND deleted = 0")

and ``ServersManager.resolve_channel_view`` reads the full role rows the same
way. A worker that warmed an administrator role before a peer deleted it (or
stripped ``administrator``) kept granting the exemption and the role's authority
for the cache TTL. The fix classifies ``srv_roles`` as auth state so the
authoritative rows are re-read on every gate check.
"""

from __future__ import annotations

import json
import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security]

_ROLE_ID = 991_001
_ROLES_SQL = "SELECT permissions FROM srv_roles WHERE id IN (?, ?) AND deleted = 0"
_ROLES_PARAMS = (_ROLE_ID, _ROLE_ID)
_CACHE_KEY = f"all:{_ROLES_SQL}:{_ROLES_PARAMS}"
_ADMIN = '{"administrator": true}'


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "srv_roles_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE srv_roles ("
        "id INTEGER PRIMARY KEY, server_id INTEGER, name TEXT, "
        "permissions TEXT, position INTEGER, is_default INTEGER DEFAULT 0, "
        "deleted INTEGER DEFAULT 0)"
    )
    instance.execute(
        "INSERT INTO srv_roles (id, server_id, name, permissions, deleted) "
        "VALUES (?, ?, ?, ?, 0)",
        (_ROLE_ID, 42, "admins", _ADMIN),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _remote_update(path: str, column: str, value) -> None:
    """Mutate the row through an independent handle (a sibling worker)."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            f"UPDATE srv_roles SET {column} = ? WHERE id = ?", (value, _ROLE_ID)
        )
        conn.commit()
    finally:
        conn.close()


def _authoritative(path: str):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT permissions, deleted FROM srv_roles WHERE id = ?", (_ROLE_ID,)
        ).fetchone()
    finally:
        conn.close()


def _is_administrator(row) -> bool:
    try:
        perms = json.loads(row["permissions"] or "{}")
    except Exception:
        return False
    return isinstance(perms, dict) and perms.get("administrator") is True


def test_srv_roles_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_ROLES_SQL) is True
    # Scoping control: an unrelated SELECT stays cacheable.
    assert (
        _query_reads_auth_state("SELECT id FROM telemetry_response_times WHERE id = ?")
        is False
    )


def test_sibling_role_deletion_is_not_masked_by_warm_query_cache(db):
    """A cached administrator role must not survive a peer-worker deletion."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_all(_ROLES_SQL, _ROLES_PARAMS)
    assert warm and _is_administrator(warm[0])

    db._cache_put(_CACHE_KEY, list(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale administrator role row must be cached"
        )

    _remote_update(db.config["path"], "deleted", 1)
    assert _authoritative(db.config["path"])[1] == 1, (
        "role deletion must really be committed"
    )

    fresh = db.fetch_all(_ROLES_SQL, _ROLES_PARAMS)
    assert fresh == [], (
        "stale cached administrator role survived a sibling-worker deletion"
    )


def test_sibling_permission_downgrade_is_not_masked(db):
    """A cached administrator grant must not survive a peer downgrade."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_all(_ROLES_SQL, _ROLES_PARAMS)
    assert warm and _is_administrator(warm[0])
    db._cache_put(_CACHE_KEY, list(warm), db._query_cache_ttl)

    _remote_update(db.config["path"], "permissions", "{}")
    assert _authoritative(db.config["path"])[0] == "{}"

    fresh = db.fetch_all(_ROLES_SQL, _ROLES_PARAMS)
    assert fresh and not _is_administrator(fresh[0]), (
        "stale cached administrator grant survived a sibling-worker downgrade"
    )


def test_srv_roles_read_does_not_warm_the_query_cache(db):
    """The fix: server-role authorization reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_all(_ROLES_SQL, _ROLES_PARAMS)
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "srv_roles read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
