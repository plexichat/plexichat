"""Bot-token credential reads must bypass the per-instance query cache.

``auth_bots`` holds the bearer-token hash and the ``disabled`` flag that gate
bot-token verification in ``VerificationMixin._verify_bot_token`` and its
LifecycleMixin mirror. Bot disable, token rotation and deletion are committed
by sibling workers and clear only their own process-local ``token_verify:*``
verdicts; this worker's private ``Database`` query cache cannot be invalidated
by them. A stale ``disabled = 0`` row (with the pre-rotation ``token_hash``)
kept a disabled or rotated-away bot authenticating until the short TTL expired.
Reads touching the table now bypass both cache lookup and fill. The test forces
a stale entry and commits the disable through an independent sqlite handle (a
sibling worker); no sleeps or wall-clock timing are involved.
"""

import sqlite3

import pytest

from src.core.database.core.execution import _query_reads_bot_token_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_BOT_SQL = "SELECT * FROM auth_bots WHERE id = ?"
_USER_ID = 985_004
_BOT_ID = 985_014


def _remote_write(db, query, params):
    """Commit a write through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute(query, params)
        conn.commit()
    finally:
        conn.close()


def _seed(db):
    db.execute(
        "INSERT OR REPLACE INTO auth_users "
        "(id, username, password_hash, permissions, created_at, updated_at) "
        "VALUES (?, ?, 'x', '{}', 0, 0)",
        (_USER_ID, f"bot-cache-owner-{_USER_ID}"),
    )
    db.execute(
        "INSERT OR REPLACE INTO auth_bots "
        "(id, owner_id, username, display_name, token_hash, permissions, "
        "created_at, disabled) VALUES (?, ?, ?, ?, ?, '{}', 0, 0)",
        (_BOT_ID, _USER_ID, f"bot-cache-{_BOT_ID}", "cache bot", "old-hash"),
    )


def _force_stale(db, params, row):
    key = f"one:{_BOT_SQL}:{params}"
    db._cache_put(key, dict(row), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale bot row must be cached"


def test_bot_token_state_reads_are_classified():
    assert _query_reads_bot_token_state(_BOT_SQL) is True
    assert (
        _query_reads_bot_token_state("SELECT disabled FROM auth_bots WHERE id = ?")
        is True
    )
    # Scoping controls: other credential tables keep their own classifiers.
    assert (
        _query_reads_bot_token_state(
            "SELECT revoked FROM auth_api_access_tokens WHERE id = ?"
        )
        is False
    )
    assert (
        _query_reads_bot_token_state("SELECT id FROM auth_users WHERE id = ?") is False
    )
    assert (
        _query_reads_bot_token_state("SELECT id FROM auth_bots_log WHERE id = ?")
        is False
    )


def test_warm_bot_row_cannot_mask_sibling_disable(db):
    """A bot disabled on a sibling worker is refused on the next live read."""
    _seed(db)
    warm = db.fetch_one(_BOT_SQL, (_BOT_ID,))
    assert warm is not None and warm["disabled"] == 0

    # Force a stale entry, then disable through an independent sqlite handle.
    _force_stale(db, (_BOT_ID,), warm)
    _remote_write(db, "UPDATE auth_bots SET disabled = 1 WHERE id = ?", (_BOT_ID,))
    live = (
        sqlite3.connect(db.config["path"])
        .execute("SELECT disabled FROM auth_bots WHERE id = ?", (_BOT_ID,))
        .fetchone()[0]
    )
    assert live == 1, "the sibling disable must really be committed"

    assert db.fetch_one(_BOT_SQL, (_BOT_ID,))["disabled"] == 1
