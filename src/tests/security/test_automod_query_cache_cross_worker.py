"""A sibling worker's automod state change must not be masked by this worker's cache.

``Database.fetch_one`` / ``fetch_all`` memoise SELECT results in a per-instance
(in-process) query cache keyed on SQL + params with a ~1s TTL. A write committed
through the same instance clears it, but a mutation committed by a sibling
worker (another process / another DB handle) cannot invalidate it.

``automod_rules.enabled`` gates whether a moderation rule fires, and an
``automod_exemptions`` row is an authorization grant that lets a channel/role
bypass automod. Both are read through cacheable fetches in the automod hot path
(AutoModManager._get_server_rules / ExemptionMixin._is_exempt). A worker that
warmed a live row before a peer disabled the rule or removed the exemption kept
applying that stale authorization verdict for the rest of the cache TTL. The fix
classifies both tables as auth state so the rows are re-read on every gate.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.automod]

_SERVER_ID = 4242
_CHANNEL_ID = 991_004
_RULE_ID = 9001
_EXEMPTION_ID = 9002

_RULES_SQL = (
    "SELECT * FROM automod_rules WHERE server_id = ? AND enabled = 1 "
    "ORDER BY priority DESC"
)
_EXEMPT_SQL = (
    "SELECT id FROM automod_exemptions "
    "WHERE server_id = ? AND target_type = 'channel' "
    "AND target_id = ? AND rule_id IS NULL"
)
_RULES_PARAMS = (_SERVER_ID,)
_EXEMPT_PARAMS = (_SERVER_ID, _CHANNEL_ID)
_RULES_CACHE_KEY = f"all:{_RULES_SQL}:{_RULES_PARAMS}"
_EXEMPT_CACHE_KEY = f"one:{_EXEMPT_SQL}:{_EXEMPT_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "automod_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE automod_rules ("
        "id INTEGER PRIMARY KEY, server_id INTEGER, name TEXT, "
        "rule_type TEXT, enabled INTEGER DEFAULT 1, config TEXT, "
        "actions TEXT, priority INTEGER DEFAULT 0)"
    )
    instance.execute(
        "CREATE TABLE automod_exemptions ("
        "id INTEGER PRIMARY KEY, server_id INTEGER, rule_id INTEGER, "
        "target_type TEXT, target_id INTEGER, created_at INTEGER, "
        "created_by INTEGER)"
    )
    instance.execute(
        "INSERT INTO automod_rules "
        "(id, server_id, name, rule_type, enabled, config, actions, priority) "
        "VALUES (?, ?, ?, ?, 1, '{}', '[]', 0)",
        (_RULE_ID, _SERVER_ID, "block-bad-word", "word_filter"),
    )
    instance.execute(
        "INSERT INTO automod_exemptions "
        "(id, server_id, rule_id, target_type, target_id, created_at, created_by) "
        "VALUES (?, ?, NULL, 'channel', ?, 0, 0)",
        (_EXEMPTION_ID, _SERVER_ID, _CHANNEL_ID),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _peer_disable_rule(path: str) -> None:
    """A sibling worker disables the rule through an independent handle."""
    conn = sqlite3.connect(path)
    try:
        conn.execute("UPDATE automod_rules SET enabled = 0 WHERE id = ?", (_RULE_ID,))
        conn.commit()
    finally:
        conn.close()


def _peer_remove_exemption(path: str) -> None:
    """A sibling worker removes the exemption through an independent handle."""
    conn = sqlite3.connect(path)
    try:
        conn.execute("DELETE FROM automod_exemptions WHERE id = ?", (_EXEMPTION_ID,))
        conn.commit()
    finally:
        conn.close()


def test_automod_state_reads_are_classified_as_auth_state():
    assert _query_reads_auth_state(_RULES_SQL) is True
    assert _query_reads_auth_state(_EXEMPT_SQL) is True
    # Scoping control: the fix must not be a global cache shutdown.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_rule_disable_is_not_masked_by_warm_query_cache(db):
    """A cached enabled=1 rule must not survive a peer-worker disable."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_all(_RULES_SQL, _RULES_PARAMS)
    assert len(warm) == 1 and warm[0]["enabled"] == 1
    db._cache_put(_RULES_CACHE_KEY, list(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _RULES_CACHE_KEY in db._query_cache, (
            "non-vacuity: stale enabled=1 rule row must be cached"
        )

    _peer_disable_rule(db.config["path"])

    # Pre-fix this returns the cached enabled=1 row, so a revoked rule keeps
    # sanctioning messages on this worker for the rest of the cache TTL.
    fresh = db.fetch_all(_RULES_SQL, _RULES_PARAMS)
    assert fresh == [], "stale enabled=1 rule survived a sibling-worker disable"


def test_sibling_exemption_removal_is_not_masked_by_warm_query_cache(db):
    """A cached exemption grant must not survive a peer-worker removal."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_EXEMPT_SQL, _EXEMPT_PARAMS)
    assert warm is not None
    db._cache_put(_EXEMPT_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _EXEMPT_CACHE_KEY in db._query_cache, (
            "non-vacuity: stale exemption row must be cached"
        )

    _peer_remove_exemption(db.config["path"])

    # Pre-fix this returns the cached exemption row, so a revoked exemption
    # keeps handing out the automod bypass for the rest of the cache TTL.
    fresh = db.fetch_one(_EXEMPT_SQL, _EXEMPT_PARAMS)
    assert fresh is None, "stale exemption survived a sibling-worker removal"


def test_automod_state_reads_do_not_warm_the_query_cache(db):
    """The fix: automod authorization reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_all(_RULES_SQL, _RULES_PARAMS)
    db.fetch_one(_EXEMPT_SQL, _EXEMPT_PARAMS)
    with db._query_cache_lock:
        assert _RULES_CACHE_KEY not in db._query_cache, (
            "automod_rules read must not warm the result cache"
        )
        assert _EXEMPT_CACHE_KEY not in db._query_cache, (
            "automod_exemptions read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
