"""A sibling worker's message soft-delete must not be masked by our query cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a short TTL. A write committed through
that same instance clears the cache, but a soft-delete committed by a sibling
worker (another process / another DB handle) cannot invalidate it.

``msg_messages.deleted`` gates whether a message resolves at all. Reaction,
forward, bookmark, embed, thread and message readers use cacheable fetch_one
reads such as

    fetch_one("SELECT * FROM msg_messages WHERE id = ? AND deleted = 0")

(e.g. ReactionManagerBase._get_message). ``msg_messages`` was absent from
``_AUTH_STATE_TABLES``, so a worker that warmed a live row before a peer
soft-deleted the message (``deleted = 1``) kept serving that cached live row
for the rest of the TTL -- a deleted message stayed readable/mutable on every
other worker.

The fix classifies ``msg_messages`` as auth state so the authoritative row is
re-read on every access gate. Tests force the stale entry in through an
independent sqlite handle and assert the deleted message no longer resolves.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_MESSAGE_SQL = "SELECT * FROM msg_messages WHERE id = ? AND deleted = 0"
_MESSAGE_ID = 277_001
_PARAMS = (_MESSAGE_ID,)
_CACHE_KEY = f"one:{_MESSAGE_SQL}:{_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "msg_message_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE msg_messages ("
        "id INTEGER PRIMARY KEY, channel_id INTEGER, author_id INTEGER, "
        "content TEXT, deleted INTEGER NOT NULL DEFAULT 0)"
    )
    instance.execute(
        "INSERT INTO msg_messages (id, channel_id, author_id, content, deleted) "
        "VALUES (?, ?, ?, ?, 0)",
        (_MESSAGE_ID, 1, 2, "soft-delete-target"),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _peer_soft_delete(path: str) -> None:
    """A sibling worker soft-deletes the message via an independent handle."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "UPDATE msg_messages SET deleted = 1 WHERE id = ?", (_MESSAGE_ID,)
        )
        conn.commit()
    finally:
        conn.close()


def test_message_gate_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_MESSAGE_SQL) is True
    # Scoping control: an unrelated SELECT stays cacheable.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_soft_delete_is_not_masked_by_warm_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_MESSAGE_SQL, _PARAMS)
    assert warm is not None and warm["deleted"] == 0
    # Force in the stale entry a pre-fix worker would have left behind.
    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale live message row must be cached"
        )

    _peer_soft_delete(db.config["path"])

    # Pre-fix this returns the cached live row, so a deleted message keeps
    # resolving/mutating on this worker for the rest of the cache TTL.
    fresh = db.fetch_one(_MESSAGE_SQL, _PARAMS)
    assert fresh is None, "stale live message survived a sibling-worker soft-delete"


def test_message_gate_read_does_not_warm_the_query_cache(db):
    with db._query_cache_lock:
        db._query_cache.clear()

    assert db.fetch_one(_MESSAGE_SQL, _PARAMS) is not None
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "msg_messages access gate must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
