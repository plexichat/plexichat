"""A sibling worker's approved-bot revocation must not be masked by our cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* cache keyed
only on SQL + params (~1s TTL, in-process). Writes committed through that same
instance clear it, but a status transition committed by a sibling worker cannot.

``_query_reads_auth_state`` bypasses that cache for credential/revocation
tables, but ``app_approved_bots`` -- whose ``status`` flag (approved/removed)
is the bot-approval authorization verdict -- was omitted. BotManagement reads
it with cacheable ``fetch_one`` calls (approve_bot / request_bot), while
remove_approved_bot() flips status to 'removed' and only invalidates a separate
per-manager bot-directory cache. A worker that warmed an approved row kept
reporting the bot as approved after a peer revoked it.

The fix classifies ``app_approved_bots`` as auth state so the authoritative row
is re-read every time. The tests force a stale approved entry in and assert the
revocation is visible on the worker holding that warm cache entry.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_APPROVED_SQL = (
    "SELECT id FROM app_approved_bots "
    "WHERE server_id = ? AND application_id = ? AND status = 'approved'"
)
_CACHE_KEY = f"one:{_APPROVED_SQL}:{(1, 2)}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "approved_bot_revoke.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE app_approved_bots ("
        "id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, "
        "application_id INTEGER NOT NULL, approved_by INTEGER NOT NULL, "
        "permissions TEXT NOT NULL DEFAULT '0', "
        "status TEXT NOT NULL DEFAULT 'approved', "
        "installed_at INTEGER NOT NULL, updated_at INTEGER NOT NULL)"
    )
    instance.execute(
        "INSERT INTO app_approved_bots "
        "(id, server_id, application_id, approved_by, permissions, "
        "status, installed_at, updated_at) "
        "VALUES (1, 1, 2, 1, '0', 'approved', 0, 0)"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _authoritative_status(path: str) -> str:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT status FROM app_approved_bots WHERE id = 1"
        ).fetchone()[0]
    finally:
        conn.close()


def test_approved_bot_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_APPROVED_SQL) is True
    assert (
        _query_reads_auth_state(
            "SELECT id FROM app_approved_bots WHERE server_id = ? AND status = 'removed'"
        )
        is True
    )
    # Scope control: an ordinary read stays cacheable.
    assert (
        _query_reads_auth_state("SELECT id FROM authz_roles WHERE user_id = ?") is False
    )


def test_sibling_revocation_is_not_masked_by_warm_query_cache(db):
    """A cached approved row must not survive a sibling worker's removal."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_APPROVED_SQL, (1, 2))
    assert warm is not None
    # Force a stale approved entry into this worker's cache, modelling an
    # earlier warm approval read. A remote status change cannot reach it.
    db._cache_put(_CACHE_KEY, dict(warm), 5.0)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale approved row must be cached"
        )

    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute("UPDATE app_approved_bots SET status = 'removed' WHERE id = 1")
        sibling.commit()
    finally:
        sibling.close()
    assert _authoritative_status(db.config["path"]) == "removed", (
        "revocation must really be committed"
    )

    fresh = db.fetch_one(_APPROVED_SQL, (1, 2))
    assert fresh is None, "stale cached approved row survived a remote revocation"
