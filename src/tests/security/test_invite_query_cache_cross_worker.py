"""A sibling worker's invite revoke must not be masked by our query cache.

``Database.fetch_one`` memoises SELECT results in a per-instance (in-process)
query cache keyed only on SQL + params, with a ~1s TTL. Writes committed through
that same instance clear the cache, but a revoke committed by a sibling worker
(another process / another DB handle) has no handle on this cache and cannot
invalidate it.

``InviteHandlers.get_invite`` / ``use_invite`` read the bearer invite credential
with ``fetch_one("SELECT * FROM srv_invites WHERE code = ? AND revoked = 0", ...)``
and gate invite resolution and server-join on ``revoked = 0``. SQL and params are
stable, so the read was served from the per-instance query cache. A sibling
worker revoking the invite cannot clear this worker's cache: the live
``revoked = 0`` row kept the invite acceptable here until the cache TTL expired.

The fix classifies ``srv_invites`` as authorization state so the invite row is
re-read from the source of truth on every use. The tests force the stale entry
in, revoke through an independent sqlite handle, and assert the dead invite is
seen as revoked on the worker that held the warm cache entry.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security]

_INVITE_ID = 992_001
_INVITE_CODE_HASH = "code-hash"
_INVITE_SQL = "SELECT * FROM srv_invites WHERE code = ? AND revoked = 0"
_INVITE_PARAMS = (_INVITE_CODE_HASH,)
_CACHE_KEY = f"one:{_INVITE_SQL}:{_INVITE_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "invite_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE srv_invites ("
        "id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE, "
        "server_id INTEGER NOT NULL, channel_id INTEGER NOT NULL, "
        "inviter_id INTEGER NOT NULL, max_age INTEGER DEFAULT 86400, "
        "max_uses INTEGER DEFAULT 0, uses INTEGER DEFAULT 0, "
        "temporary INTEGER DEFAULT 0, created_at INTEGER NOT NULL, "
        "expires_at INTEGER, revoked INTEGER DEFAULT 0)"
    )
    instance.execute(
        "INSERT INTO srv_invites "
        "(id, code, server_id, channel_id, inviter_id, created_at, revoked) "
        "VALUES (?, ?, 1, 2, 3, 0, 0)",
        (_INVITE_ID, _INVITE_CODE_HASH),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _revoke_remotely(db):
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE srv_invites SET revoked = 1 WHERE id = ? AND revoked = 0",
            (_INVITE_ID,),
        )
        sibling.commit()
    finally:
        sibling.close()


def _committed_revoked(db):
    conn = sqlite3.connect(db.config["path"])
    try:
        return conn.execute(
            "SELECT revoked FROM srv_invites WHERE id = ?", (_INVITE_ID,)
        ).fetchone()[0]
    finally:
        conn.close()


def test_invite_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_INVITE_SQL) is True
    assert (
        _query_reads_auth_state("SELECT id FROM authz_invites WHERE code = ?") is False
    )


def test_sibling_revoke_is_not_masked_by_warm_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_INVITE_SQL, _INVITE_PARAMS)
    assert warm and warm["revoked"] == 0

    db._cache_put(_CACHE_KEY, dict(warm) if warm else warm, db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, "non-vacuity: stale invite must be cached"

    _revoke_remotely(db)
    assert _committed_revoked(db) == 1, "revoke must really be committed"

    fresh = db.fetch_one(_INVITE_SQL, _INVITE_PARAMS)
    assert fresh is None, "stale revoked=0 invite survived a remote revoke"
