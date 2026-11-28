"""auth_bots reads must bypass the per-instance query cache.

``auth_bots`` holds each bot's bearer-token hash, ``disabled`` flag and
delegated permission map. ``_verify_bot_token`` (and its LifecycleMixin mirror)
reads ``SELECT * FROM auth_bots WHERE id = ?`` and uses that row directly as the
authentication verdict. ``Database.fetch_one`` served that read from a cache
private to one Database instance, with no cross-worker invalidation. A sibling
worker's ``disable_bot`` / ``regenerate_bot_token`` / ``update_bot_permissions``
/ ``delete_bot`` commit could not clear this instance's cached ``disabled = 0``
row, so a killed or rotated bot token kept authenticating here until the short
TTL expired. Reads touching the table are now classified as auth state and
bypass both the cache lookup and the cache fill. The tests force a stale entry
and commit the revocation through an independent sqlite handle (a sibling
worker); no sleeps or wall-clock timing are involved.
"""

import sqlite3

import pytest

from src.core.database.core.execution import _query_reads_bot_token_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

# Exact projection used by VerificationMixin/LifecycleMixin._verify_bot_token.
_VERIFY_SQL = "SELECT * FROM auth_bots WHERE id = ?"
_BOT_ID = 984_108
_OWNER_ID = 984_008


def _remote_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _seed_owner(db, owner_id):
    db.execute(
        "INSERT OR IGNORE INTO auth_users "
        "(id, account_type, username, password_hash, permissions, created_at, updated_at) "
        "VALUES (?, 'user', ?, '!', ?, 0, 0)",
        (owner_id, f"sec108-owner-{owner_id}", '{"messages.send": true}'),
    )


def _seed_bot(db, bot_id, disabled=0, token_hash="hash-initial"):
    _seed_owner(db, _OWNER_ID)
    db.execute(
        "INSERT OR REPLACE INTO auth_bots "
        "(id, owner_id, username, display_name, token_hash, permissions, "
        "created_at, disabled) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            bot_id,
            _OWNER_ID,
            f"sec108-bot-{bot_id}",
            "sec108 bot",
            token_hash,
            '{"messages.send": true}',
            0,
            disabled,
        ),
    )


def _force_stale(db, params, row):
    key = f"one:{_VERIFY_SQL}:{params}"
    db._cache_put(key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale bot row must be cached"


def test_bot_token_state_reads_are_classified():
    assert _query_reads_bot_token_state(_VERIFY_SQL) is True
    assert (
        _query_reads_bot_token_state(
            "SELECT token_hash FROM auth_bots WHERE id = ?"
        )
        is True
    )
    # Scoping controls: other classified tables and near-miss names stay
    # cacheable (word-boundary matching, fail closed on over-match only).
    assert (
        _query_reads_bot_token_state(
            "SELECT revoked FROM auth_api_access_tokens WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_bot_token_state("SELECT id FROM auth_users WHERE id = ?")
        is False
    )
    assert (
        _query_reads_bot_token_state(
            "SELECT id FROM auth_bot_requests WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_bot_token_state(
            "SELECT id FROM auth_bots_archive WHERE id = ?"
        )
        is False
    )


def test_warm_bot_row_cannot_mask_sibling_disable(db):
    """A bot disabled by a peer worker is disabled on the next authoritative read."""
    _seed_bot(db, _BOT_ID, disabled=0)
    assert db.fetch_one(_VERIFY_SQL, (_BOT_ID,))["disabled"] == 0

    _force_stale(
        db,
        (_BOT_ID,),
        {
            "id": _BOT_ID,
            "disabled": 0,
            "token_hash": "hash-initial",
            "permissions": '{"messages.send": true}',
        },
    )
    _remote_write(
        db,
        "UPDATE auth_bots SET disabled = 1 WHERE id = ?",
        (_BOT_ID,),
    )
    conn = sqlite3.connect(db.config["path"])
    try:
        disabled = conn.execute(
            "SELECT disabled FROM auth_bots WHERE id = ?", (_BOT_ID,)
        ).fetchone()[0]
    finally:
        conn.close()
    assert disabled == 1, "the sibling bot disable must really be committed"

    fresh = db.fetch_one(_VERIFY_SQL, (_BOT_ID,))
    assert fresh["disabled"] == 1, "stale enabled bot survived a sibling-worker disable"


def test_warm_bot_row_cannot_mask_sibling_token_rotation(db):
    """A token_hash rotated by a peer worker is observed on the next read."""
    bid = _BOT_ID + 1
    _seed_bot(db, bid, disabled=0, token_hash="hash-before")
    assert db.fetch_one(_VERIFY_SQL, (bid,))["token_hash"] == "hash-before"

    _force_stale(
        db,
        (bid,),
        {"id": bid, "disabled": 0, "token_hash": "hash-before"},
    )
    _remote_write(
        db,
        "UPDATE auth_bots SET token_hash = ? WHERE id = ?",
        ("hash-after-rotation", bid),
    )
    fresh = db.fetch_one(_VERIFY_SQL, (bid,))
    assert fresh["token_hash"] == "hash-after-rotation", (
        "stale token hash survived a sibling-worker rotation"
    )


def test_bot_token_read_does_not_populate_query_cache(db):
    bid = _BOT_ID + 2
    _seed_bot(db, bid)
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_VERIFY_SQL, (bid,))
    key = f"one:{_VERIFY_SQL}:{(bid,)}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "bot token-state verification read must never be cached"
        )
