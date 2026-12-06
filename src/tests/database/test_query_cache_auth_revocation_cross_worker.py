"""A sibling worker's logout/lock must not be masked by this worker's query cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* (in-process)
cache keyed only on SQL + params, with a ~1s TTL. Writes committed through that
same instance clear the cache, but a revoke/lock committed by a sibling worker
(another process / another DB handle) cannot: it has no handle on this cache.

The session verifier reads its authoritative ``revoked`` / ``account_locked``
state with ``fetch_one(_SESSION_VERIFY_SQL, ...)``. A worker that verified a
session just before a remote logout still holds the ``revoked = 0`` row in its
query cache. When the shared ``token_verify:*`` verdict is invalidated by the
revoke, that worker re-verifies and used to be served the stale cached row for
up to 1s -- authenticating a credential that is already dead everywhere.

The fix makes auth/credential reads bypass the per-instance query cache. This
test forces the stale entry in, revokes from a second sqlite handle to the same
file, and asserts the authoritative state is what the verifier observes.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database.core import Database
from src.core.database.core.execution import _query_reads_auth_state

from src.core.auth.managers.session.verification import _SESSION_VERIFY_SQL

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_CACHE_KEY = f"one:{_SESSION_VERIFY_SQL}:(1,)"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "auth_revoke.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE auth_sessions ("
        "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, token_hash TEXT NOT NULL, "
        "revoked INTEGER NOT NULL DEFAULT 0, expires_at INTEGER, "
        "last_activity INTEGER NOT NULL DEFAULT 0, device_id INTEGER, "
        "ip_index TEXT, ua_index TEXT)"
    )
    instance.execute(
        "CREATE TABLE auth_users ("
        "id INTEGER PRIMARY KEY, username TEXT, permissions TEXT, account_type TEXT, "
        "account_locked INTEGER NOT NULL DEFAULT 0, "
        "force_username_change INTEGER NOT NULL DEFAULT 0, "
        "deletion_status TEXT NOT NULL DEFAULT 'active')"
    )
    instance.execute(
        "CREATE TABLE auth_devices ("
        "id INTEGER PRIMARY KEY, user_id INTEGER, trusted INTEGER NOT NULL DEFAULT 0)"
    )
    instance.execute(
        "INSERT INTO auth_users (id, username, permissions, account_type) "
        "VALUES (1, 'victim', '[]', 'user')"
    )
    instance.execute("INSERT INTO auth_devices (id, user_id, trusted) VALUES (1, 1, 1)")
    instance.execute(
        "INSERT INTO auth_sessions (id, user_id, token_hash, revoked, expires_at) "
        "VALUES (1, 1, 'hash', 0, 9999999999999)"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _authoritative(path: str) -> tuple[int, int]:
    """Read the live row through an independent handle (a sibling worker)."""
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT revoked, account_locked FROM auth_sessions "
            "JOIN auth_users ON auth_users.id = auth_sessions.user_id "
            "WHERE auth_sessions.id = 1"
        ).fetchone()
    finally:
        conn.close()


def test_remote_revoke_is_not_masked_by_warm_query_cache(db):
    """A cached ``revoked=0`` verdict must not survive a sibling-worker revoke."""
    with db._query_cache_lock:
        db._query_cache.clear()

    live = db.fetch_one(_SESSION_VERIFY_SQL, (1,))
    assert live is not None
    assert live["revoked"] == 0 and live["account_locked"] == 0

    # Force the exact stale "still valid" row into this worker's per-instance
    # cache, modelling an earlier warm verification on this worker. This is the
    # entry a remote revoke has no way to invalidate.
    db._cache_put(_CACHE_KEY, dict(live), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale verdict must be cached"
        )

    # A sibling worker commits the logout + account lock through its OWN handle.
    # This never touches this worker's query cache.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute("UPDATE auth_sessions SET revoked = 1 WHERE id = 1")
        sibling.execute("UPDATE auth_users SET account_locked = 1 WHERE id = 1")
        sibling.commit()
    finally:
        sibling.close()

    assert _authoritative(db.config["path"]) == (1, 1), (
        "revoke must really be committed"
    )

    # This worker re-verifies. Before the fix the stale cached row (revoked=0)
    # is returned and the dead credential is accepted: the assertion fails.
    fresh = db.fetch_one(_SESSION_VERIFY_SQL, (1,))
    assert fresh is not None
    assert fresh["revoked"] == 1, "stale cached revoked=0 row survived a remote logout"
    assert fresh["account_locked"] == 1, (
        "stale cached unlocked row survived a remote lock"
    )


def test_auth_state_reads_bypass_the_per_instance_cache(db):
    """The fix: auth-state reads are never cached; ordinary reads still are."""
    assert _query_reads_auth_state(_SESSION_VERIFY_SQL) is True
    assert (
        _query_reads_auth_state(
            "SELECT revoked FROM auth_api_access_tokens WHERE id = ?"
        )
        is True
    )
    assert _query_reads_auth_state("SELECT id FROM auth_passkeys WHERE revoked = 0")
    assert (
        _query_reads_auth_state("SELECT role FROM authz_roles WHERE user_id = ?")
        is False
    )

    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_SESSION_VERIFY_SQL, (1,))
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "auth read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
