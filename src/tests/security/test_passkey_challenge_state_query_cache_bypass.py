"""Passkey-challenge reads must bypass the per-instance query cache.

``PasskeyManager.verify_registration`` and ``PasskeyManager.verify_authentication``
read ``auth_passkey_challenges`` with ``used = 0`` as the verdict that the
challenge may still be redeemed for a credential registration or a fresh, fully
authenticated session. ``Database.fetch_one`` served that read from a cache
private to one Database instance, with no cross-worker invalidation. A sibling
worker consuming the same challenge (``UPDATE ... SET used = 1``), or the reaper
deleting an expired challenge, could not clear this instance's cached ``used = 0``
row, so a spent challenge stayed redeemable until the short TTL expired. Reads
touching the table are now classified as auth state and bypass both the cache
lookup and the cache fill. The tests force a stale entry and commit the
consumption through an independent sqlite handle (a sibling worker); no sleeps
or wall-clock timing are involved.
"""

import sqlite3

import pytest
import utils.config as config
from src.core.database.core import Database
from src.core.database.core.execution import _query_reads_passkey_challenge_state

pytestmark = [pytest.mark.unit, pytest.mark.security]

_STATE_SQL = "SELECT used FROM auth_passkey_challenges WHERE challenge_id = ?"
_REDEEM_SQL = (
    "SELECT * FROM auth_passkey_challenges "
    "WHERE challenge_id = ? AND challenge_type = ? AND used = 0"
)
_CHALLENGE_ID = 219_101
_USER_ID = 219_102
_CHALLENGE_STR = "sec219-challenge"
_EXPIRES = 9_999_999_999_999


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "sec219_passkey_challenges.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE auth_passkey_challenges ("
        "id INTEGER PRIMARY KEY, challenge_id TEXT NOT NULL, "
        "user_id INTEGER, challenge_type TEXT NOT NULL, challenge BLOB NOT NULL, "
        "device_name TEXT, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL, "
        "used INTEGER DEFAULT 0)"
    )
    instance.execute(
        "INSERT INTO auth_passkey_challenges "
        "(id, challenge_id, user_id, challenge_type, challenge, expires_at, "
        "created_at, used) VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
        (
            _CHALLENGE_ID,
            _CHALLENGE_STR,
            _USER_ID,
            "authentication",
            b"challenge-bytes",
            _EXPIRES,
            0,
        ),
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


def _force_stale(db, key, row):
    db._cache_put(key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale used=0 row must be cached"


def test_passkey_challenge_state_reads_are_classified():
    assert _query_reads_passkey_challenge_state(_STATE_SQL) is True
    assert _query_reads_passkey_challenge_state(_REDEEM_SQL) is True
    # Scoping controls: the credential table and near-miss names stay cacheable.
    assert (
        _query_reads_passkey_challenge_state(
            "SELECT * FROM auth_passkeys WHERE credential_id = ?"
        )
        is False
    )
    assert (
        _query_reads_passkey_challenge_state(
            "SELECT used FROM auth_passkey_challenges_archive WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_passkey_challenge_state(
            "SELECT used FROM auth_2fa_challenges WHERE id = ?"
        )
        is False
    )
    assert _query_reads_passkey_challenge_state("SELECT 1 AS x") is False


def test_warm_unused_challenge_cannot_mask_sibling_consumption(db):
    """A challenge consumed on a peer worker is not redeemable on this one."""
    params = (_CHALLENGE_STR,)
    # Warm this instance's view of the unspent challenge.
    warm = db.fetch_one(_STATE_SQL, params)
    assert warm is not None and warm["used"] == 0
    redeemed = db.fetch_one(_REDEEM_SQL, (_CHALLENGE_STR, "authentication"))
    assert redeemed is not None and redeemed["used"] == 0

    # Force both stale verdicts into this instance's private cache. Without the
    # classification these entries have no cross-worker invalidation path.
    state_key = f"one:{_STATE_SQL}:{params}"
    redeem_key = f"one:{_REDEEM_SQL}:{(_CHALLENGE_STR, 'authentication')}"
    _force_stale(db, state_key, warm)
    _force_stale(db, redeem_key, redeemed)

    # Sibling worker consumes the challenge through its own sqlite handle.
    _remote_write(
        db,
        "UPDATE auth_passkey_challenges SET used = 1 WHERE id = ?",
        (_CHALLENGE_ID,),
    )
    # Prove the sibling write really committed, independently of this instance.
    conn = sqlite3.connect(db.config["path"])
    try:
        used = conn.execute(
            "SELECT used FROM auth_passkey_challenges WHERE id = ?", (_CHALLENGE_ID,)
        ).fetchone()[0]
    finally:
        conn.close()
    assert used == 1, "the sibling consumption must really be committed"

    fresh = db.fetch_one(_STATE_SQL, params)
    assert fresh is not None and fresh["used"] == 1, (
        "stale used=0 challenge survived a sibling-worker consumption"
    )
    redeemable = db.fetch_one(_REDEEM_SQL, (_CHALLENGE_STR, "authentication"))
    assert redeemable is None, (
        "a spent challenge was still redeemable from this instance's cache"
    )


def test_passkey_challenge_read_does_not_populate_query_cache(db):
    cid = _CHALLENGE_STR + "-2"
    db.execute(
        "INSERT INTO auth_passkey_challenges "
        "(id, challenge_id, user_id, challenge_type, challenge, expires_at, "
        "created_at, used) VALUES (?, ?, ?, ?, ?, ?, ?, 0)",
        (_CHALLENGE_ID + 1, cid, _USER_ID, "authentication", b"c", _EXPIRES, 0),
    )
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_STATE_SQL, (cid,))
    key = f"one:{_STATE_SQL}:{(cid,)}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "passkey-challenge single-use read must never be cached"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not global.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
