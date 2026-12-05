"""2FA challenge reads must bypass the per-instance query cache.

``TwoFactorManager.complete_2fa`` reads ``auth_2fa_challenges`` and treats a
row with ``used = 0`` as the verdict that the challenge may still be exchanged
for a fresh, fully authenticated session. ``Database.fetch_one`` served that
read from a cache private to one Database instance, with no cross-worker
invalidation. A sibling worker consuming the same challenge
(``UPDATE auth_2fa_challenges SET used = 1``) could not clear this instance's
cached ``used = 0`` row, so a spent challenge stayed redeemable until the short
TTL expired. Reads touching the table are now classified as auth state and
bypass both the cache lookup and the cache fill. The tests force a stale entry
and commit the consumption through an independent sqlite handle (a sibling
worker); no sleeps or wall-clock timing are involved.
"""

import sqlite3

import pytest
import utils.config as config
from src.core.database.core import Database
from src.core.database.core.execution import _query_reads_2fa_challenge_state

pytestmark = [pytest.mark.unit, pytest.mark.security]

_CHALLENGE_SQL = "SELECT * FROM auth_2fa_challenges WHERE id = ?"
_CHALLENGE_ID = 116_101
_USER_ID = 116_102


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "sec116_2fa.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE auth_2fa_challenges ("
        "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, "
        "token_hash TEXT NOT NULL, device_id INTEGER, ip_index TEXT, "
        "ip_encrypted TEXT, ua_index TEXT, ua_encrypted TEXT, "
        "created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, "
        "used INTEGER DEFAULT 0, attempts INTEGER DEFAULT 0)"
    )
    instance.execute(
        "INSERT INTO auth_2fa_challenges "
        "(id, user_id, token_hash, created_at, expires_at, used, attempts) "
        "VALUES (?, ?, ?, ?, ?, 0, 0)",
        (_CHALLENGE_ID, _USER_ID, "challenge-hash", 0, 9999999999999),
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


def _force_stale_unused(db, params, row):
    key = f"one:{_CHALLENGE_SQL}:{params}"
    db._cache_put(key, row, db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale used=0 row must be cached"


def test_2fa_challenge_state_reads_are_classified():
    assert _query_reads_2fa_challenge_state(_CHALLENGE_SQL) is True
    assert (
        _query_reads_2fa_challenge_state(
            "SELECT used FROM auth_2fa_challenges WHERE user_id = ?"
        )
        is True
    )
    # Scoping controls: other classified tables and near-miss names stay
    # cacheable (word-boundary matching, fail closed on over-match only).
    assert (
        _query_reads_2fa_challenge_state(
            "SELECT used FROM auth_email_tokens WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_2fa_challenge_state(
            "SELECT id FROM auth_2fa_challenges_archive WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_2fa_challenge_state("SELECT id FROM auth_sessions WHERE id = ?")
        is False
    )


def test_warm_unused_challenge_cannot_mask_sibling_consumption(db):
    """A challenge consumed by a peer worker is re-read as spent."""
    params = (_CHALLENGE_ID,)
    stale = {
        "id": _CHALLENGE_ID,
        "user_id": _USER_ID,
        "token_hash": "challenge-hash",
        "created_at": 0,
        "expires_at": 9999999999999,
        "used": 0,
        "attempts": 0,
    }
    _force_stale_unused(db, params, stale)

    _remote_write(
        db,
        "UPDATE auth_2fa_challenges SET used = 1 WHERE id = ?",
        params,
    )
    conn = sqlite3.connect(db.config["path"])
    try:
        used = conn.execute(
            "SELECT used FROM auth_2fa_challenges WHERE id = ?", params
        ).fetchone()[0]
    finally:
        conn.close()
    assert used == 1, "the sibling consumption must really be committed"

    fresh = db.fetch_one(_CHALLENGE_SQL, params)
    assert fresh is not None and fresh["used"] == 1, (
        "stale used=0 challenge survived a sibling-worker consumption"
    )


def test_2fa_challenge_read_does_not_populate_query_cache(db):
    cid = _CHALLENGE_ID + 1
    db.execute(
        "INSERT INTO auth_2fa_challenges "
        "(id, user_id, token_hash, created_at, expires_at, used, attempts) "
        "VALUES (?, ?, ?, ?, ?, 0, 0)",
        (cid, _USER_ID, "challenge-hash-2", 0, 9999999999999),
    )
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_CHALLENGE_SQL, (cid,))
    key = f"one:{_CHALLENGE_SQL}:{(cid,)}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "2FA challenge single-use read must never be cached"
        )
