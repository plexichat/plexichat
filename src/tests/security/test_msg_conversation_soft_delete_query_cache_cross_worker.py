"""A sibling worker's conversation soft-delete must not be masked by our cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a short TTL. A write committed through
that same instance clears it, but a soft-delete committed by a sibling worker
(another process / another DB handle) cannot invalidate it.

``msg_conversations.deleted`` gates access to a conversation's artifacts,
message history and reactions. Artifact scope validation
(``_conversation_server_id_uncached`` / ``_authorize_scope`` in
``src/api/routes/artifacts_helpers.py``) plus the message-list and reaction
readers use cacheable ``fetch_one`` reads that filter ``deleted = 0``.
``msg_conversations`` was absent from ``_AUTH_STATE_TABLES``, so a worker that
warmed a live row before a peer soft-deleted the conversation kept serving that
cached live row for the rest of the cache TTL -- a deleted conversation kept
authorizing access on every other worker.

The fix classifies ``msg_conversations`` as auth state so the authoritative row
is re-read on every access gate. The test forces the stale entry in through an
independent sqlite handle and asserts the deleted conversation no longer
resolves.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_CONVERSATION_ID = 7_700_014
_CONVERSATION_SQL = (
    "SELECT metadata FROM msg_conversations WHERE id = ? AND deleted = 0"
)
_PARAMS = (_CONVERSATION_ID,)
_CACHE_KEY = f"one:{_CONVERSATION_SQL}:{_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "msg_conversation_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE msg_conversations ("
        "id INTEGER PRIMARY KEY, owner_id INTEGER, conversation_type TEXT, "
        "metadata TEXT, deleted INTEGER NOT NULL DEFAULT 0, deleted_at INTEGER)"
    )
    instance.execute(
        "INSERT INTO msg_conversations "
        "(id, owner_id, conversation_type, metadata, deleted) "
        "VALUES (?, ?, ?, ?, 0)",
        (_CONVERSATION_ID, 1, "dm", '{"server_id": 42}'),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _peer_soft_delete(path: str) -> None:
    """A sibling worker soft-deletes the conversation through its own handle."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "UPDATE msg_conversations SET deleted = 1, deleted_at = ? WHERE id = ?",
            (1, _CONVERSATION_ID),
        )
        conn.commit()
    finally:
        conn.close()


def test_conversation_gate_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_CONVERSATION_SQL) is True
    assert (
        _query_reads_auth_state(
            "SELECT deleted FROM msg_conversations WHERE id = ?"
        )
        is True
    )
    # Control: the classification stays scoped to credential/revocation state.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_soft_delete_is_not_masked_by_warm_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_CONVERSATION_SQL, _PARAMS)
    assert warm is not None and "server_id" in warm["metadata"]
    # Force in the stale entry a pre-fix worker would have left behind.
    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale live conversation row must be cached"
        )

    _peer_soft_delete(db.config["path"])

    # Pre-fix this returns the cached live row, so a deleted conversation keeps
    # authorizing artifact/message/reaction access for the cache TTL.
    fresh = db.fetch_one(_CONVERSATION_SQL, _PARAMS)
    assert fresh is None, "stale live conversation survived a sibling-worker soft-delete"


def test_conversation_gate_read_does_not_warm_the_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    assert db.fetch_one(_CONVERSATION_SQL, _PARAMS) is not None
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "msg_conversations access gate must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
