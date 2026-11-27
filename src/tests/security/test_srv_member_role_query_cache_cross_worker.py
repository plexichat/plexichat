"""A sibling worker's role revocation must not be masked by our query cache.

``Database.fetch_all`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a short TTL. A write through that same
instance clears the cache, but a role revocation committed by a sibling worker
(another process / another DB handle) cannot invalidate it.

``srv_member_roles`` rows are authorization grants: MemberCrudMixin.get_member
resolves a member's role ids through the cacheable read

    fetch_all("SELECT role_id FROM srv_member_roles WHERE member_id = ?")

and those ids feed server/channel permission checks and the automod exemption.
A peer worker's ``DELETE FROM srv_member_roles`` (kick/ban/leave, temporary
membership purge or explicit role removal) cannot evict this instance's cache,
so a revoked role kept granting its permissions here for the rest of the TTL.

``srv_member_roles`` was absent from ``_AUTH_STATE_TABLES``. The fix classifies
it as auth state so the authoritative rows are re-read on every access gate.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_ROLE_SQL = "SELECT role_id FROM srv_member_roles WHERE member_id = ?"
_MEMBER_ID = 297_001
_ROLE_ID = 297_010
_PARAMS = (_MEMBER_ID,)
_CACHE_KEY = f"all:{_ROLE_SQL}:{_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "srv_member_role_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE srv_member_roles ("
        "id INTEGER PRIMARY KEY, member_id INTEGER, role_id INTEGER, "
        "assigned_at INTEGER)"
    )
    instance.execute(
        "INSERT INTO srv_member_roles (id, member_id, role_id, assigned_at) "
        "VALUES (?, ?, ?, 0)",
        (297_000, _MEMBER_ID, _ROLE_ID),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _peer_revoke_role(path: str) -> None:
    """A sibling worker revokes the role assignment via an independent handle."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "DELETE FROM srv_member_roles WHERE member_id = ?", (_MEMBER_ID,)
        )
        conn.commit()
    finally:
        conn.close()


def test_member_role_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_ROLE_SQL) is True
    # Scoping control: an unrelated SELECT stays cacheable.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_role_revocation_is_not_masked_by_warm_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_all(_ROLE_SQL, _PARAMS)
    assert warm == [{"role_id": _ROLE_ID}]
    # Force in the stale entry a pre-fix worker would have left behind.
    db._cache_put(_CACHE_KEY, list(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale role grant must be cached"
        )

    _peer_revoke_role(db.config["path"])

    # Pre-fix this returns the cached grant, so a revoked role keeps granting
    # permissions on this worker for the rest of the cache TTL.
    fresh = db.fetch_all(_ROLE_SQL, _PARAMS)
    assert fresh == [], "stale role grant survived a sibling-worker revocation"


def test_member_role_gate_read_does_not_warm_the_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    assert db.fetch_all(_ROLE_SQL, _PARAMS) != []
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "srv_member_roles access gate must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
