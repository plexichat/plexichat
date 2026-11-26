"""A sibling worker's WS-ticket consumption must not be masked by our query cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed only on SQL + params, with a ~1s TTL. Writes committed through
that same instance clear the cache, but a ticket burned by a sibling worker
(another process / another DB handle) has no handle on this cache and cannot
invalidate it.

``TicketMixin._verify_ws_ticket`` (and its mirror in ``LifecycleMixin``) reads the
single-use credential with ``fetch_one("SELECT * FROM auth_ws_tickets WHERE id = ?")``
and gates the gateway handshake on ``row["used"]``. SQL and params are stable, so
the read was served from the per-instance query cache. A sibling worker consuming
the ticket through its own Database instance cannot clear this worker's cache: the
burned ``used = 0`` row kept the ticket acceptable here until the cache TTL expired.

The fix classifies ``auth_ws_tickets`` as credential state so the ticket row is
re-read from the source of truth on every verification. The tests force the stale
entry in, consume through an independent sqlite handle, and assert the burned
ticket is seen as used on the worker that held the warm cache entry.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security]

_TICKET_ID = 983_001
_TICKET_SQL = "SELECT * FROM auth_ws_tickets WHERE id = ?"
_TICKET_PARAMS = (_TICKET_ID,)
_CACHE_KEY = f"one:{_TICKET_SQL}:{_TICKET_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "ws_ticket_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE auth_ws_tickets ("
        "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, session_id INTEGER, "
        "ticket_hash TEXT NOT NULL, created_at INTEGER NOT NULL, "
        "expires_at INTEGER NOT NULL, used INTEGER DEFAULT 0)"
    )
    instance.execute(
        "INSERT INTO auth_ws_tickets "
        "(id, user_id, session_id, ticket_hash, created_at, expires_at, used) "
        "VALUES (?, 1, 2, 'ticket-hash', 0, 9999999999999, 0)",
        (_TICKET_ID,),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _consume_remotely(db):
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE auth_ws_tickets SET used = 1 WHERE id = ? AND used = 0",
            (_TICKET_ID,),
        )
        sibling.commit()
    finally:
        sibling.close()


def _committed_used(db):
    conn = sqlite3.connect(db.config["path"])
    try:
        return conn.execute(
            "SELECT used FROM auth_ws_tickets WHERE id = ?", (_TICKET_ID,)
        ).fetchone()[0]
    finally:
        conn.close()


def test_ws_ticket_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_TICKET_SQL) is True
    # Control: the classification stays scoped to credential/authorization state.
    assert (
        _query_reads_auth_state("SELECT id FROM authz_roles WHERE user_id = ?") is False
    )


def test_sibling_consumption_is_not_masked_by_warm_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_TICKET_SQL, _TICKET_PARAMS)
    assert warm and warm["used"] == 0

    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, "non-vacuity: stale ticket must be cached"

    _consume_remotely(db)
    assert _committed_used(db) == 1, "consumption must really be committed"

    fresh = db.fetch_one(_TICKET_SQL, _TICKET_PARAMS)
    assert fresh is not None and fresh["used"] == 1, (
        "stale used=0 WS ticket survived a remote sibling consumption"
    )


def test_auth_state_ticket_read_does_not_populate_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_TICKET_SQL, _TICKET_PARAMS)
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "WS-ticket credential read must never be cached"
        )
