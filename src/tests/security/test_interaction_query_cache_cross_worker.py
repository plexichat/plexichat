"""A sibling worker's interaction consumption must not be masked by our query cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a ~1s TTL. A write committed through that
same instance clears it, but a ``responded = 1`` flip committed by a sibling
worker (another process / another DB handle) cannot invalidate this worker's
private cache.

``app_interactions`` carries credential state: ``token_hash`` is the bearer
credential verified by ``InteractionHandler.verify_interaction_token`` and the
single-use ``responded`` flag gates the one-shot original response in
``InteractionHandler.respond``. Both read the row through a cacheable
``fetch_one("SELECT ... FROM app_interactions WHERE id = ?")``. A worker that
warmed the row before a peer consumed it kept the stale ``responded = 0``
verdict for the cache TTL. The fix classifies ``app_interactions`` as auth state
so the authoritative row is re-read on every verification.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.applications.interactions.handler import InteractionHandler
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

# Exact SQL projection (and whitespace) used by InteractionHandler.get_interaction.
_INTERACTION_SQL = (
    "SELECT id, application_id, interaction_type, data, server_id,\n"
    "                      channel_id, user_id, token_hash, version, message_id,\n"
    "                      locale, server_locale, created_at, responded,\n"
    "                      response_payload_encrypted\n"
    "               FROM app_interactions WHERE id = ?"
)
_INTERACTION_ID = 1
_CACHE_KEY = f"one:{_INTERACTION_SQL}:{(_INTERACTION_ID,)}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "app_interactions_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE app_interactions ("
        "id INTEGER PRIMARY KEY, application_id INTEGER, interaction_type INTEGER, "
        "data TEXT, server_id INTEGER, channel_id INTEGER, user_id INTEGER, "
        "token_hash TEXT, version INTEGER, message_id INTEGER, locale TEXT, "
        "server_locale TEXT, created_at INTEGER, responded INTEGER DEFAULT 0, "
        "response_payload_encrypted TEXT)"
    )
    instance.execute(
        "INSERT INTO app_interactions "
        "(id, application_id, interaction_type, user_id, token_hash, version, "
        "created_at, responded) "
        "VALUES (1, 10, 1, 42, 'tok_hash', 1, 1000, 0)"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _authoritative(path: str) -> int:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT responded FROM app_interactions WHERE id = 1"
        ).fetchone()[0]
    finally:
        conn.close()


def _consume_remotely(path: str) -> None:
    sibling = sqlite3.connect(path)
    try:
        sibling.execute("UPDATE app_interactions SET responded = 1 WHERE id = 1")
        sibling.commit()
    finally:
        sibling.close()


def test_interaction_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_INTERACTION_SQL) is True
    # Control: the classification stays scoped, not a global cache shutdown.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_consumption_is_not_masked_by_warm_query_cache(db):
    """A cached ``responded = 0`` row must not survive a peer-worker consumption."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_INTERACTION_SQL, (_INTERACTION_ID,))
    assert warm is not None
    assert warm["responded"] == 0

    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale consumed-row verdict must be cached"
        )

    _consume_remotely(db.config["path"])
    assert _authoritative(db.config["path"]) == 1, (
        "consumption must really be committed"
    )

    fresh = db.fetch_one(_INTERACTION_SQL, (_INTERACTION_ID,))
    assert fresh is not None
    assert fresh["responded"] == 1, (
        "stale cached responded=0 survived a sibling-worker consumption"
    )


def test_interaction_read_does_not_warm_the_query_cache(db):
    """The fix: interaction credential reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_INTERACTION_SQL, (_INTERACTION_ID,))
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "app_interactions read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache


def test_handler_responded_gate_is_fresh_after_peer_consumption(db):
    """End-to-end: the one-shot response gate must see the peer's consume."""
    with db._query_cache_lock:
        db._query_cache.clear()

    handler = InteractionHandler.__new__(InteractionHandler)
    handler._db = db
    handler._config = {}

    warm = handler.get_interaction(_INTERACTION_ID)
    assert warm is not None
    assert warm.responded is False

    db._cache_put(
        _CACHE_KEY,
        dict(db.fetch_one("SELECT * FROM app_interactions WHERE id = 1")),
        db._query_cache_ttl,
    )
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale interaction row must be cached"
        )

    _consume_remotely(db.config["path"])
    assert _authoritative(db.config["path"]) == 1

    fresh = handler.get_interaction(_INTERACTION_ID)
    assert fresh is not None
    assert fresh.responded is True, (
        "stale responded=False verdict survived a sibling-worker consumption"
    )
