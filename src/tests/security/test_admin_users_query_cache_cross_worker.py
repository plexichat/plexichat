"""A sibling worker's admin credential rotation must not be masked by our query cache.

``AdminAuthMixin.login`` reads the admin credential row (password hash, TOTP
secret/flag, must_setup_otp) with ``Database.fetch_one`` and uses it directly:
the password is verified against that cached hash and the TOTP flags decide
which second-factor phase the login enters.  That read used to be served from
``Database``'s *per-instance* query-result cache (SQL + params, ~1s TTL,
in-process only).  ``PasswordMixin._rotate_admin_password_and_revoke_sessions``
writes the new hash and evicts admin sessions, but that write -- committed by a
sibling worker / another DB handle -- cannot invalidate this worker's private
cache.

A worker that warmed the admin row before a remote password/TOTP rotation kept
accepting the old password (and the old 2FA state) until the TTL expired.  The
fix classifies ``admin_users`` as credential state so the authoritative row is
re-read on every call.  The tests force the stale entry in, rotate the
credential from an independent sqlite handle, and assert the dead credential
is not resurrected.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_ADMIN_LOGIN_SQL = (
    "SELECT id, password_hash, totp_secret, totp_secret_encrypted, "
    "totp_enabled, must_setup_otp FROM admin_users WHERE username = ?"
)
_CACHE_KEY = f"one:{_ADMIN_LOGIN_SQL}:('admin',)"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "admin_credential.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE admin_users ("
        "id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, "
        "password_hash TEXT NOT NULL, totp_secret TEXT, "
        "totp_secret_encrypted TEXT, totp_enabled INTEGER DEFAULT 0, "
        "must_setup_otp INTEGER DEFAULT 1)"
    )
    instance.execute(
        "INSERT INTO admin_users "
        "(id, username, password_hash, totp_secret, totp_enabled, must_setup_otp) "
        "VALUES (1, 'admin', 'old-hash', NULL, 1, 0)"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _authoritative(path: str):
    """Read the rotated credential through an independent (sibling) handle."""
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT password_hash, totp_enabled FROM admin_users WHERE id = 1"
        ).fetchone()
    finally:
        conn.close()


def test_admin_login_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_ADMIN_LOGIN_SQL) is True
    # Control: the fix is scoped, not a global cache shutdown.
    assert (
        _query_reads_auth_state("SELECT id FROM authz_roles WHERE user_id = ?") is False
    )


def test_remote_credential_rotation_is_not_masked_by_warm_query_cache(db):
    """A cached old password hash must not survive a sibling-worker rotation."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_ADMIN_LOGIN_SQL, ("admin",))
    assert warm is not None
    assert warm["password_hash"] == "old-hash" and warm["totp_enabled"] == 1

    # Force the exact stale row into this worker's per-instance cache, modelling
    # an earlier warm login on this worker. A remote rotation cannot evict it.
    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale admin row must be cached"
        )

    # A sibling worker commits the credential rotation through its OWN handle.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE admin_users SET password_hash = ?, totp_enabled = 0 WHERE id = 1",
            ("new-hash",),
        )
        sibling.commit()
    finally:
        sibling.close()

    assert _authoritative(db.config["path"]) == ("new-hash", 0), (
        "credential rotation must really be committed"
    )

    # This worker re-reads the credential. Before the fix the stale cached row
    # (old hash / old TOTP state) is returned and the dead credential survives.
    fresh = db.fetch_one(_ADMIN_LOGIN_SQL, ("admin",))
    assert fresh is not None
    assert fresh["password_hash"] == "new-hash", (
        "stale cached password hash survived a remote rotation"
    )
    assert fresh["totp_enabled"] == 0, (
        "stale cached TOTP state survived a remote rotation"
    )


def test_admin_auth_read_does_not_warm_the_query_cache(db):
    """The fix: admin credential reads bypass the per-instance result cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_ADMIN_LOGIN_SQL, ("admin",))
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "admin credential read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
