"""A sibling worker's stash-grant revocation must not be masked by our query cache.

StashManagerBase._grant_permissions resolves a share grant with
Database.fetch_one("SELECT permissions_json, expires_at FROM stash_grants ... "
"AND revoked_at IS NULL", (item_id, str(user_id))). The SQL and params are
stable (expiry is compared in Python against a fresh clock), so the read was
served from the per-instance query-result cache (SQL + params, ~1s TTL,
in-process only). A revoke committed on a sibling worker updates
stash_grants.revoked_at through its OWN Database instance and cannot clear this
worker's private cache: the revoked grant kept granting edit/share access here
until the TTL expired.

The fix classifies stash_grants as authorization state so the grant row is
re-read from the source of truth on every check. The tests force the stale
entry in, revoke through an independent sqlite handle, and assert the dead
grant is denied on the worker that held the warm cache entry.
"""

from __future__ import annotations

import sqlite3

import pytest

from src.core.database.core.execution import _query_reads_auth_state
from src.core.suite.stash.stash_manager_base import StashManagerBase

pytestmark = [pytest.mark.unit, pytest.mark.security]

_GRANT_SQL = (
    "SELECT permissions_json, expires_at FROM stash_grants "
    "WHERE item_id = ? AND subject_type = 'user' AND subject_id = ? "
    "AND revoked_at IS NULL"
)
_ITEM_ID = 981_001
_SUBJECT_ID = "981002"
_GRANT_ID = 981_003


def _ensure_active_user(db, user_id, username):
    """Seed a live auth_users row for a grant issuer/subject.

    GRANT_ISSUER_ACTIVE_SQL / GRANT_SUBJECT_ACTIVE_SQL re-check both the
    issuer and the grantee in auth_users, so the probe needs authoritative
    active rows for those ids. The shared ``db`` fixture supplies the full
    migrated schema (including the NOT NULL password_hash/permissions
    columns) but no row for the probe's ids.
    """
    db.execute(
        "INSERT INTO auth_users "
        "(id, username, password_hash, permissions, created_at, updated_at, "
        "account_locked, deletion_status) "
        "VALUES (?, ?, 'probe-hash', '[]', 0, 0, 0, 'active') "
        "ON CONFLICT(id) DO UPDATE SET "
        "account_locked = 0, deletion_status = 'active'",
        (int(user_id), username),
    )


def _seed(db):
    _ensure_active_user(db, 1, "stash_grant_probe_issuer")
    _ensure_active_user(db, int(_SUBJECT_ID), "stash_grant_probe_subject")
    db.execute("DELETE FROM stash_grants WHERE item_id = ?", (_ITEM_ID,))
    db.execute("DELETE FROM stash_items WHERE id = ?", (_ITEM_ID,))
    db.execute(
        "INSERT INTO stash_items "
        "(id, owner_id, item_type, title, scope, server_id, created_at, updated_at) "
        "VALUES (?, 1, 'note', 'cache probe', 'personal', NULL, 0, 0)",
        (_ITEM_ID,),
    )
    db.execute(
        "INSERT INTO stash_grants "
        "(id, item_id, subject_type, subject_id, permissions_json, expires_at, "
        "revoked_at, created_by, created_at) "
        "VALUES (?, ?, 'user', ?, '[\"edit\", \"share\"]', NULL, NULL, 1, 0)",
        (_GRANT_ID, _ITEM_ID, _SUBJECT_ID),
    )
    with db._query_cache_lock:
        db._query_cache.clear()


def _cache_key():
    return f"one:{_GRANT_SQL}:{(_ITEM_ID, _SUBJECT_ID)}"


def _revoke_remotely(db):
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE stash_grants SET revoked_at = ? WHERE id = ?",
            (999_999, _GRANT_ID),
        )
        sibling.commit()
    finally:
        sibling.close()


def _committed_revoked_at(db):
    conn = sqlite3.connect(db.config["path"])
    try:
        return conn.execute(
            "SELECT revoked_at FROM stash_grants WHERE id = ?", (_GRANT_ID,)
        ).fetchone()[0]
    finally:
        conn.close()


def _probe(db):
    mgr = StashManagerBase.__new__(StashManagerBase)
    mgr._db = db
    return mgr


def test_stash_grant_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_GRANT_SQL) is True
    # Control: the classification stays scoped to credential/authorization state.
    assert (
        _query_reads_auth_state("SELECT id FROM authz_roles WHERE user_id = ?") is False
    )


def test_sibling_revocation_is_not_masked_by_warm_query_cache(db):
    _seed(db)
    warm = db.fetch_one(_GRANT_SQL, (_ITEM_ID, _SUBJECT_ID))
    assert warm is not None

    key = _cache_key()
    db._cache_put(key, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale grant must be cached"

    _revoke_remotely(db)
    assert _committed_revoked_at(db) is not None, "revoke must really be committed"

    fresh = db.fetch_one(_GRANT_SQL, (_ITEM_ID, _SUBJECT_ID))
    assert fresh is None, (
        "stale cached revoked_at IS NULL grant survived a remote revoke"
    )


def test_revoked_grant_denies_access_despite_warm_cache(db):
    _seed(db)
    mgr = _probe(db)
    assert mgr._grant_permissions(_ITEM_ID, 981002, "edit") is True

    warm = db.fetch_one(_GRANT_SQL, (_ITEM_ID, _SUBJECT_ID))
    key = _cache_key()
    db._cache_put(key, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale grant must be cached"

    _revoke_remotely(db)
    assert _committed_revoked_at(db) is not None
    assert mgr._grant_permissions(_ITEM_ID, 981002, "edit") is False
