"""Admin-bearer session revocation reads must bypass the query cache.

``AdminAuthMixin.validate_session`` authenticates an admin bearer with a
``Database.fetch_all`` read of ``admin_sessions`` (the caller's ``admin_roles``
permission payloads are joined in the same statement). A sibling worker's
``logout`` commits ``DELETE FROM admin_sessions WHERE token = ?`` and clears
only that worker's own Database instance's private query-result cache: a warm
authenticated row here kept accepting a logged-out admin bearer until the short
TTL expired. Reads touching the table now bypass both cache lookup and fill.
The regression test forces the stale row in, commits the logout through an
independent sqlite handle (a sibling worker), and asserts the fresh
authoritative verdict -- no sleeps or wall-clock timing are involved.
"""

import sqlite3

import pytest
import utils.config as config
from src.core.database.core import Database
from src.core.database.core.execution import _query_reads_admin_session_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_ADMIN_SESSION_SQL = (
    "SELECT admin_id FROM admin_sessions WHERE token = ? AND expires_at > ?"
)
_PROD_ADMIN_SESSION_SQL = (
    "SELECT s.admin_id, r.permissions FROM admin_sessions s "
    "LEFT JOIN admin_role_assignments a ON a.admin_id = s.admin_id "
    "LEFT JOIN admin_roles r ON r.id = a.role_id "
    "WHERE s.token = ? AND s.expires_at > ?"
)
_TOKEN_HASH = "admin-session-cache-token-hash-986014"
_ADMIN_ID = 986_014
_NOW = 9_999_999_999


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "sec177_admin_sessions.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE admin_sessions ("
        "id INTEGER PRIMARY KEY, admin_id INTEGER NOT NULL, token TEXT NOT NULL, "
        "created_at INTEGER, expires_at INTEGER)"
    )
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


def _seed_session(db, token_hash=_TOKEN_HASH):
    db.execute(
        "INSERT INTO admin_sessions (id, admin_id, token, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (_ADMIN_ID, _ADMIN_ID, token_hash, 0, _NOW + 1_000),
    )


def _params(token_hash=_TOKEN_HASH):
    return (token_hash, _NOW)


def _force_stale(db, params, rows):
    key = f"all:{_ADMIN_SESSION_SQL}:{params}"
    db._cache_put(key, list(rows), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale auth row must be cached"
    return key


def test_admin_session_state_reads_are_classified():
    assert _query_reads_admin_session_state(_ADMIN_SESSION_SQL) is True
    assert _query_reads_admin_session_state(_PROD_ADMIN_SESSION_SQL) is True
    assert (
        _query_reads_admin_session_state(
            "SELECT * FROM admin_sessions WHERE admin_id = ?"
        )
        is True
    )
    # Scoping controls: near-miss names and other credential state stay cacheable.
    assert (
        _query_reads_admin_session_state(
            "SELECT admin_id FROM admin_sessions_archive WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_admin_session_state("SELECT id FROM auth_sessions WHERE id = ?")
        is False
    )
    assert (
        _query_reads_admin_session_state("SELECT id FROM auth_users WHERE id = ?")
        is False
    )
    assert _query_reads_admin_session_state("SELECT 1 AS x") is False


def test_warm_authenticated_row_cannot_mask_sibling_logout(db):
    """A bearer logged out on a sibling worker fails validation on next read."""
    params = _params()
    _seed_session(db)
    warm = db.fetch_all(_ADMIN_SESSION_SQL, params)
    assert warm and warm[0]["admin_id"] == _ADMIN_ID

    # No cross-worker invalidation path for this entry.
    key = _force_stale(db, params, warm)

    # Sibling worker logs the token out through an independent sqlite handle.
    _remote_write(db, "DELETE FROM admin_sessions WHERE token = ?", (_TOKEN_HASH,))
    remaining = sqlite3.connect(db.config["path"]).execute(
        "SELECT COUNT(*) FROM admin_sessions WHERE token = ?", (_TOKEN_HASH,)
    ).fetchone()[0]
    assert remaining == 0, "the sibling logout must really be committed"

    fresh = db.fetch_all(_ADMIN_SESSION_SQL, params)
    assert fresh == [], "stale authenticated row masked a sibling-worker logout"
    with db._query_cache_lock:
        assert key not in db._query_cache, "revoked session must not be re-cached"


def test_admin_session_read_does_not_populate_query_cache(db):
    token = _TOKEN_HASH + "-b"
    _seed_session(db, token)
    params = _params(token)
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_all(_ADMIN_SESSION_SQL, params)
    key = f"all:{_ADMIN_SESSION_SQL}:{params}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "admin session auth read must never warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not global.
    db.fetch_all("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "all:SELECT 1 AS x:None" in db._query_cache
