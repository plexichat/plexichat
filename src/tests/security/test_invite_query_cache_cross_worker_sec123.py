"""Invite authz state must bypass the per-instance query cache.

``srv_invites`` carries the invite bearer credential and its ``revoked`` flag.
``InviteHandlers.get_invite`` / ``use_invite`` read

    "SELECT * FROM srv_invites WHERE code = ? AND revoked = 0"

via ``Database.fetch_one`` and treat a returned row as the invite-resolution /
join verdict. ``fetch_one`` memoises that row in a *per-instance* query cache
keyed only on SQL + params with a short TTL. A revoke committed by a sibling
worker (another process / another sqlite handle) cannot invalidate it, so this
worker kept resolving and redeeming a revoked invite until the TTL expired.

Reads touching ``srv_invites`` now bypass both cache lookup and fill. The test
forces the stale ``revoked = 0`` row in, commits the revoke through an
independent sqlite handle (a sibling worker), and asserts the authoritative
verdict on the worker that held the warm cache entry. No sleeps or wall-clock
timing are involved.
"""

import sqlite3

import pytest

from src.core.database.core.execution import _query_reads_invite_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_INVITE_SQL = "SELECT * FROM srv_invites WHERE code = ? AND revoked = 0"
_CODE = "sec123-invite-code"
_INVITE_ID = 923_014
_PARAMS = (_CODE,)


@pytest.fixture
def db(db):
    """Seed a live invite on the shared conftest db fixture."""
    with db._query_cache_lock:
        db._query_cache.clear()
    db.execute("PRAGMA foreign_keys = OFF")
    db.execute(
        "INSERT OR REPLACE INTO srv_invites "
        "(id, code, server_id, channel_id, inviter_id, created_at, revoked) "
        "VALUES (?, ?, ?, ?, ?, 0, 0)",
        (_INVITE_ID, _CODE, 1, 1, 1),
    )
    with db._query_cache_lock:
        db._query_cache.clear()
    return db


def _peer_revoke(db):
    """Revoke through an independent handle, like a sibling worker."""
    conn = sqlite3.connect(db.config["path"])
    try:
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute(
            "UPDATE srv_invites SET revoked = 1 WHERE id = ? AND revoked = 0",
            (_INVITE_ID,),
        )
        conn.commit()
    finally:
        conn.close()


def _committed_revoked(db):
    conn = sqlite3.connect(db.config["path"])
    try:
        return conn.execute(
            "SELECT revoked FROM srv_invites WHERE id = ?", (_INVITE_ID,)
        ).fetchone()[0]
    finally:
        conn.close()


def test_invite_reads_are_classified():
    assert _query_reads_invite_state(_INVITE_SQL) is True
    assert (
        _query_reads_invite_state("SELECT revoked FROM srv_invites WHERE code = ?")
        is True
    )
    # Scoping controls: related authz tables and ordinary reads stay cacheable.
    assert (
        _query_reads_invite_state(
            "SELECT role_id FROM srv_member_roles WHERE member_id = ?"
        )
        is False
    )
    assert (
        _query_reads_invite_state("SELECT id FROM srv_roles WHERE id = ?")
        is False
    )
    assert _query_reads_invite_state("SELECT 1 AS x") is False


def test_peer_revoke_is_not_masked_by_warm_query_cache(db):
    """A cached revoked=0 row must not survive a sibling-worker revoke."""
    warm = db.fetch_one(_INVITE_SQL, _PARAMS)
    assert warm is not None and warm["revoked"] == 0

    # This entry has no invalidation hook a peer could call.
    key = f"one:{_INVITE_SQL}:{_PARAMS}"
    db._cache_put(key, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert key in db._query_cache, "non-vacuity: stale invite must be cached"

    _peer_revoke(db)
    assert _committed_revoked(db) == 1, "the sibling revoke must really be committed"

    fresh = db.fetch_one(_INVITE_SQL, _PARAMS)
    assert fresh is None, "stale revoked=0 invite survived a sibling-worker revoke"


def test_invite_read_does_not_populate_query_cache(db):
    """The invite gate read re-reads rows instead of warming its cache."""
    db.fetch_one(_INVITE_SQL, _PARAMS)
    key = f"one:{_INVITE_SQL}:{_PARAMS}"
    with db._query_cache_lock:
        assert key not in db._query_cache, (
            "invite authz read must never warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not global.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
