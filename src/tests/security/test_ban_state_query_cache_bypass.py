"""srv_bans reads must bypass the per-instance query cache.

``add_member`` (and the automod ban check) call
``fetch_one("SELECT 1 FROM srv_bans WHERE server_id = ? AND user_id = ?")`` and
treat the row as the verdict that decides whether a user may join a server.
``Database.fetch_one`` served that read from a cache private to one Database
instance, with no cross-worker invalidation. A sibling worker's ban
(``INSERT INTO srv_bans``) could not clear this instance's cached ``None``
("not banned") row, so a banned user kept being admitted until the short TTL
expired. Reads touching the table are now classified as auth state and bypass
both the cache lookup and the cache fill. The tests force a stale entry and
commit the ban through an independent sqlite handle (a sibling worker); no
sleeps or wall-clock timing are involved.
"""

import sqlite3

import pytest
import utils.config as config
from src.core.database.core import Database
from src.core.database.core.execution import _query_reads_ban_state

pytestmark = [pytest.mark.unit, pytest.mark.security]

_BAN_SQL = "SELECT 1 FROM srv_bans WHERE server_id = ? AND user_id = ?"
_SERVER_ID = 108_501
_USER_ID = 108_502
_BAN_ID = 108_503


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "sec108_bans.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE srv_bans (id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, "
        "user_id INTEGER NOT NULL, created_at INTEGER NOT NULL)"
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


def _force_stale_none(db, params):
    key = f"one:{_BAN_SQL}:{params}"
    db._cache_put(key, None, db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, (
            "non-vacuity: stale no-ban verdict must be cached"
        )


def test_ban_state_reads_are_classified():
    assert _query_reads_ban_state(_BAN_SQL) is True
    assert _query_reads_ban_state("SELECT * FROM srv_bans WHERE server_id = ?") is True
    # Scoping controls: other classified tables and near-miss names stay
    # cacheable (word-boundary matching, fail closed on over-match only).
    assert (
        _query_reads_ban_state(
            "SELECT revoked FROM auth_api_access_tokens WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_ban_state("SELECT disabled FROM auth_bots WHERE id = ?") is False
    )
    assert _query_reads_ban_state("SELECT id FROM srv_bans_audit WHERE id = ?") is False


def test_warm_no_ban_cannot_mask_sibling_ban(db):
    """A ban committed by a peer worker is visible on the next authoritative read."""
    params = (_SERVER_ID, _USER_ID)
    assert db.fetch_one(_BAN_SQL, params) is None  # warms cache with "not banned"

    _force_stale_none(db, params)
    _remote_write(
        db,
        "INSERT INTO srv_bans (id, server_id, user_id, created_at) VALUES (?, ?, ?, ?)",
        (_BAN_ID, _SERVER_ID, _USER_ID, 0),
    )
    conn = sqlite3.connect(db.config["path"])
    try:
        count = conn.execute(
            "SELECT COUNT(*) FROM srv_bans WHERE server_id = ? AND user_id = ?", params
        ).fetchone()[0]
    finally:
        conn.close()
    assert count == 1, "the sibling ban must really be committed"

    fresh = db.fetch_one(_BAN_SQL, params)
    assert fresh is not None, "stale no-ban verdict survived a sibling-worker ban"


def test_ban_state_read_does_not_populate_query_cache(db):
    params = (_SERVER_ID + 1, _USER_ID + 1)
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_BAN_SQL, params)
    key = f"one:{_BAN_SQL}:{params}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "ban membership-gate read must never be cached"
        )
