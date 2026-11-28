"""User account-state reads must bypass the per-instance query cache.

``auth_users.account_locked`` / ``deletion_status`` are live authorization
state: webhook execution (``verify_webhook_owner_active``), bot-owner checks
and session verification deliberately re-read them on every request because an
admin status-toggle or deletion-freeze writes ``auth_users`` directly from a
sibling worker without touching the credential row. ``Database.fetch_one`` /
``fetch_all`` memoize that re-read in a cache private to one Database instance
with no cross-worker invalidation, so a cached ``account_locked = 0`` /
``deletion_status = 'active'`` row kept a locked/frozen creator's credential
working here until the short TTL expired.

Reads touching ``auth_users`` now bypass both cache lookup and fill. The test
forces a stale active row into this worker's cache, commits the lock/freeze
through an independent sqlite handle (a sibling worker), and asserts the live
authoritative verdict. No sleeps or wall-clock timing are involved.
"""

import sqlite3

import pytest

from src.core.database.core.execution import _query_reads_auth_user_state
from src.core.webhooks.exceptions import InvalidWebhookTokenError
from src.core.webhooks.manager.crud import verify_webhook_owner_active

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_OWNER_SQL = "SELECT account_locked, deletion_status FROM auth_users WHERE id = ?"
_BULK_SQL = (
    "SELECT account_locked, deletion_status, id FROM auth_users WHERE id IN (?)"
)
_OWNER_ID = 987_014
_USERNAME = f"auth-user-state-cache-owner-{_OWNER_ID}"


def _remote_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _committed(db, column):
    conn = sqlite3.connect(db.config["path"])
    try:
        return conn.execute(
            f"SELECT {column} FROM auth_users WHERE id = ?", (_OWNER_ID,)
        ).fetchone()[0]
    finally:
        conn.close()


@pytest.fixture
def active_owner(db):
    with db._query_cache_lock:
        db._query_cache.clear()
    db.execute(
        "INSERT OR REPLACE INTO auth_users "
        "(id, username, password_hash, permissions, created_at, updated_at, "
        "account_locked, deletion_status) "
        "VALUES (?, ?, 'x', '{}', 0, 0, 0, 'active')",
        (_OWNER_ID, _USERNAME),
    )
    return db


def _force_stale(db, row):
    key = f"one:{_OWNER_SQL}:{(_OWNER_ID,)}"
    db._cache_put(key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale owner row must be cached"


def test_auth_user_account_state_reads_are_classified():
    assert _query_reads_auth_user_state(_OWNER_SQL) is True
    assert _query_reads_auth_user_state(_BULK_SQL) is True
    assert (
        _query_reads_auth_user_state(
            "SELECT u.account_locked FROM auth_users u "
            "JOIN auth_sessions s ON s.user_id = u.id"
        )
        is True
    )
    # Scoping controls: near-miss tables and other auth state stay cacheable.
    assert (
        _query_reads_auth_user_state("SELECT id FROM auth_users_archive WHERE id = ?")
        is False
    )
    assert (
        _query_reads_auth_user_state("SELECT trusted FROM auth_devices WHERE id = ?")
        is False
    )
    assert (
        _query_reads_auth_user_state("SELECT id FROM webhook_webhooks WHERE id = ?")
        is False
    )
    assert _query_reads_auth_user_state("SELECT 1 AS x") is False


def test_warm_active_owner_row_cannot_mask_sibling_lock(active_owner):
    db = active_owner
    warm = db.fetch_one(_OWNER_SQL, (_OWNER_ID,))
    assert warm is not None and warm["account_locked"] == 0
    _force_stale(db, warm)

    verify_webhook_owner_active(db, _OWNER_ID)  # warm verdict still active

    _remote_write(
        db, "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (_OWNER_ID,)
    )
    assert _committed(db, "account_locked") == 1, "sibling lock must be committed"

    fresh = db.fetch_one(_OWNER_SQL, (_OWNER_ID,))
    assert fresh is not None and fresh["account_locked"] == 1, (
        "a stale active row masked a sibling-worker account lock"
    )
    with pytest.raises(InvalidWebhookTokenError):
        verify_webhook_owner_active(db, _OWNER_ID)


def test_warm_active_owner_row_cannot_mask_sibling_deletion_freeze(active_owner):
    db = active_owner
    warm = db.fetch_one(_OWNER_SQL, (_OWNER_ID,))
    assert warm is not None and warm["deletion_status"] == "active"
    _force_stale(db, warm)

    verify_webhook_owner_active(db, _OWNER_ID)  # warm verdict still active

    _remote_write(
        db,
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?",
        (_OWNER_ID,),
    )
    assert _committed(db, "deletion_status") == "frozen", "sibling freeze must commit"

    fresh = db.fetch_one(_OWNER_SQL, (_OWNER_ID,))
    assert fresh is not None and fresh["deletion_status"] == "frozen", (
        "a stale active row masked a sibling-worker deletion freeze"
    )
    with pytest.raises(InvalidWebhookTokenError):
        verify_webhook_owner_active(db, _OWNER_ID)


def test_auth_user_read_does_not_populate_query_cache(active_owner):
    db = active_owner
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_OWNER_SQL, (_OWNER_ID,))
    key = f"one:{_OWNER_SQL}:{(_OWNER_ID,)}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "auth user account-state read must never warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not global.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
