"""Role-assignment / role-permission reads must bypass the per-instance query cache.

``get_permissions_bulk`` and ``get_channel_view_user_ids`` resolve the server
permission verdict with

    "SELECT r.permissions FROM srv_roles r "
    "INNER JOIN srv_member_roles mr ON r.id = mr.role_id "
    "WHERE mr.member_id = ? AND r.deleted = 0"

through ``Database.fetch_all``. ``fetch_all`` memoises that row set in a
*per-instance* query cache keyed only on SQL + params with a short TTL. A role
revocation committed by a sibling worker (a DELETE on ``srv_member_roles`` or
an UPDATE on ``srv_roles.permissions``) cannot invalidate it, so this worker
kept granting the stale permission until the TTL expired.

Reads touching ``srv_member_roles`` or ``srv_roles`` now bypass both cache
lookup and fill. The test forces the stale grant into the cache, commits the
revocation through an independent sqlite handle (a sibling worker), and
asserts the authoritative permission verdict on the worker that held the warm
entry. No sleeps or wall-clock timing are involved.
"""

import json
import sqlite3

import pytest
import utils.config as config
from src.core.database.core import Database
from src.core.database.core.execution import (
    _query_reads_member_role_state,
    _query_reads_role_state,
)
from src.core.servers.permission_utils import calculate_base_permissions

pytestmark = [pytest.mark.unit, pytest.mark.security]

_ROLE_SQL = (
    "SELECT r.permissions FROM srv_roles r "
    "INNER JOIN srv_member_roles mr ON r.id = mr.role_id "
    "WHERE mr.member_id = ? AND r.deleted = 0"
)
_MEMBER_ID = 141_001
_ROLE_ID = 141_002
_GRANT = json.dumps({"messages.send": True})
_REVOKED = json.dumps({"messages.send": False})


@pytest.fixture
def db(tmp_path):
    """Isolated Database instance backed by its own sqlite file."""
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "sec141_role_state.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE srv_roles (id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, "
        "permissions TEXT, deleted INTEGER DEFAULT 0)"
    )
    instance.execute(
        "CREATE TABLE srv_member_roles "
        "(member_id INTEGER NOT NULL, role_id INTEGER NOT NULL)"
    )
    instance.execute(
        "INSERT INTO srv_roles (id, server_id, permissions, deleted) "
        "VALUES (?, ?, ?, 0)",
        (_ROLE_ID, 1, _GRANT),
    )
    instance.execute(
        "INSERT INTO srv_member_roles (member_id, role_id) VALUES (?, ?)",
        (_MEMBER_ID, _ROLE_ID),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _peer_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _committed_permissions(db):
    conn = sqlite3.connect(db.config["path"])
    try:
        return conn.execute(
            "SELECT permissions FROM srv_roles WHERE id = ?", (_ROLE_ID,)
        ).fetchone()[0]
    finally:
        conn.close()


def _verdict(db):
    rows = db.fetch_all(_ROLE_SQL, (_MEMBER_ID,))
    return calculate_base_permissions([dict(r) for r in rows])


def _force_stale(db, rows):
    key = f"all:{_ROLE_SQL}:{(_MEMBER_ID,)}"
    db._cache_put(key, rows, db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale role rows must be cached"
    return key


def test_role_state_reads_are_classified():
    assert _query_reads_member_role_state(_ROLE_SQL) is True
    assert (
        _query_reads_member_role_state(
            "SELECT member_id, role_id FROM srv_member_roles WHERE member_id = ?"
        )
        is True
    )
    assert _query_reads_role_state(_ROLE_SQL) is True
    assert (
        _query_reads_role_state("SELECT permissions FROM srv_roles WHERE id = ?")
        is True
    )
    # Scoping controls: near-miss names and unrelated tables stay cacheable
    # (word-boundary matching, fail closed on over-match only).
    assert (
        _query_reads_member_role_state("SELECT 1 FROM srv_member_roles_archive")
        is False
    )
    assert _query_reads_role_state("SELECT 1 FROM srv_roles_audit") is False
    assert _query_reads_role_state("SELECT 1 FROM srv_channel_overrides") is False
    assert _query_reads_member_role_state("SELECT 1 FROM srv_servers") is False
    assert _query_reads_role_state("SELECT 1 AS x") is False


def test_warm_grant_cannot_mask_sibling_permission_revocation(db):
    """A cached grant must not survive a sibling worker's permission change."""
    assert _verdict(db).get("messages.send") is True
    _force_stale(db, db.fetch_all(_ROLE_SQL, (_MEMBER_ID,)))

    _peer_write(
        db,
        "UPDATE srv_roles SET permissions = ? WHERE id = ?",
        (_REVOKED, _ROLE_ID),
    )
    assert _committed_permissions(db) == _REVOKED, "sibling revoke must really commit"

    assert _verdict(db).get("messages.send") is not True, (
        "stale role grant survived a sibling-worker permission revocation"
    )


def test_warm_assignment_cannot_mask_sibling_role_removal(db):
    """A cached role assignment must not survive a sibling worker's DELETE."""
    assert _verdict(db).get("messages.send") is True
    _force_stale(db, db.fetch_all(_ROLE_SQL, (_MEMBER_ID,)))

    _peer_write(
        db,
        "DELETE FROM srv_member_roles WHERE member_id = ? AND role_id = ?",
        (_MEMBER_ID, _ROLE_ID),
    )
    assert _verdict(db) == {}, "stale role assignment survived a sibling-worker removal"


def test_role_state_read_does_not_populate_query_cache(db):
    """Role authz reads re-read rows instead of warming the result cache."""
    with db._query_cache_lock:
        db._query_cache.clear()
    db.fetch_all(_ROLE_SQL, (_MEMBER_ID,))
    key = f"all:{_ROLE_SQL}:{(_MEMBER_ID,)}"
    with db._query_cache_lock:
        assert key not in db._query_cache, "role authz read must never warm the cache"

    # A non-auth SELECT remains cacheable -- the fix is scoped, not global.
    db.fetch_all("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "all:SELECT 1 AS x:None" in db._query_cache
