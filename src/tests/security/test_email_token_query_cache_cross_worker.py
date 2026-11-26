"""A sibling worker's password-reset redemption must not be masked by our query cache.

``Database.fetch_one`` / ``fetch_all`` memoise SELECT results in a *per-instance*
(in-process) query cache keyed on SQL + params with a ~1s TTL. A write committed
through that same instance clears it, but a token redemption / supersession
committed by a sibling worker (another process / another DB handle) cannot
invalidate this worker's private cache.

``_query_reads_auth_state`` bypasses that cache for credential/authorization
tables, but ``auth_email_tokens`` -- which carries the single-use ``used`` flag
that makes a password-reset link one-time -- was omitted. The reset gate in
``src.core.auth.managers.password.PasswordMixin.reset_password`` reads it
directly with ``SELECT * FROM auth_email_tokens WHERE id = ?``. A worker that
warmed that row before a sibling redeemed/superseded it kept the stale
``used = 0`` row and could replay the already-consumed reset credential for the
rest of the TTL. The fix classifies ``auth_email_tokens`` as auth state so the
authoritative row is re-read on every call.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_TOKEN_SQL = "SELECT * FROM auth_email_tokens WHERE id = ?"
_CACHE_KEY = f"one:{_TOKEN_SQL}:(1,)"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "email_token.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE auth_email_tokens ("
        "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, token_hash TEXT, "
        "token_type TEXT NOT NULL DEFAULT 'reset_password', "
        "used INTEGER NOT NULL DEFAULT 0, created_at INTEGER, expires_at INTEGER)"
    )
    instance.execute(
        "INSERT INTO auth_email_tokens "
        "(id, user_id, token_hash, token_type, used, created_at, expires_at) "
        "VALUES (1, 7, 'hash', 'reset_password', 0, 0, 9999999999999)"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _authoritative(path: str) -> int:
    """Read the live ``used`` flag through an independent (sibling) handle."""
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT used FROM auth_email_tokens WHERE id = 1"
        ).fetchone()[0]
    finally:
        conn.close()


def test_email_token_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_TOKEN_SQL) is True
    # Control: the fix is scoped, not a global cache shutdown.
    assert (
        _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False
    )


def test_remote_token_redemption_is_not_masked_by_warm_query_cache(db):
    """A cached ``used=0`` row must not survive a sibling-worker redemption."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_TOKEN_SQL, (1,))
    assert warm is not None
    assert warm["used"] == 0

    # Force the exact stale, still-valid row into this worker's per-instance
    # cache, modelling an earlier warm check on this worker. A remote
    # redemption has no handle on this cache and cannot evict it.
    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale unused token row must be cached"
        )

    # A sibling worker redeems the single-use token through its OWN handle.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute("UPDATE auth_email_tokens SET used = 1 WHERE id = 1")
        sibling.commit()
    finally:
        sibling.close()

    assert _authoritative(db.config["path"]) == 1, (
        "redemption must really be committed"
    )

    # This worker re-checks the token. Before the fix the stale cached
    # ``used=0`` row is returned and the consumed reset credential is accepted.
    fresh = db.fetch_one(_TOKEN_SQL, (1,))
    assert fresh is not None
    assert fresh["used"] == 1, (
        "stale cached used=0 row survived a sibling-worker redemption"
    )


def test_email_token_read_does_not_warm_the_query_cache(db):
    """The fix: token authorization reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_TOKEN_SQL, (1,))
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "password-reset token read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
