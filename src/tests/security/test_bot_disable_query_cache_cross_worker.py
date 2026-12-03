"""A sibling worker's bot disable must not be masked by this worker's query cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* cache keyed
only on SQL + params, with a ~1s TTL. Writes committed through that same
instance clear it, but a disable committed by a sibling worker (another process
or another DB handle) cannot.

``_query_reads_auth_state`` bypasses that cache for credential/revocation
tables, but ``auth_bots`` -- which carries the bot's own ``disabled`` flag and
token hash -- was omitted. A bot token is a long-lived bearer credential whose
``TokenInfo`` is rebuilt from ``SELECT * FROM auth_bots WHERE id = ?`` on every
cold verification. ``disable_bot`` drops the shared ``token_verify:*`` verdict,
so a sibling worker re-verifies -- but is served its stale cached ``disabled=0``
bot row and re-caches a positive verdict for the full verify TTL, keeping a
dead bearer credential alive across workers.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_BOT_SQL = "SELECT * FROM auth_bots WHERE id = ?"
_CACHE_KEY = f"one:{_BOT_SQL}:(1,)"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "bot_revoke.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE auth_bots ("
        "id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL, username TEXT, "
        "permissions TEXT NOT NULL DEFAULT '{}', token_hash TEXT NOT NULL, "
        "disabled INTEGER NOT NULL DEFAULT 0)"
    )
    instance.execute(
        "INSERT INTO auth_bots (id, owner_id, username, token_hash, disabled) "
        "VALUES (1, 1, 'victim_bot', 'hash', 0)"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _authoritative(path: str) -> int:
    """Read the live bot row through an independent handle (a sibling worker)."""
    conn = sqlite3.connect(path)
    try:
        return conn.execute("SELECT disabled FROM auth_bots WHERE id = 1").fetchone()[0]
    finally:
        conn.close()


def test_bot_auth_state_reads_bypass_the_per_instance_cache():
    assert _query_reads_auth_state(_BOT_SQL) is True
    assert (
        _query_reads_auth_state("SELECT disabled FROM auth_bots WHERE id = ?") is True
    )
    # scoping: an ordinary read remains cacheable
    assert _query_reads_auth_state("SELECT id FROM auth_servers WHERE id = ?") is False


def test_remote_bot_disable_is_not_masked_by_warm_query_cache(db):
    """A cached ``disabled=0`` bot row must not survive a sibling-worker disable."""
    with db._query_cache_lock:
        db._query_cache.clear()

    live = db.fetch_one(_BOT_SQL, (1,))
    assert live is not None
    assert live["disabled"] == 0

    # Force the exact stale "still enabled" row into this worker's cache,
    # modelling an earlier warm verification. A remote disable cannot reach it.
    db._cache_put(_CACHE_KEY, dict(live), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale bot verdict must be cached"
        )

    # A sibling worker disables the bot through its OWN handle. This never
    # touches this worker's per-instance query cache.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute("UPDATE auth_bots SET disabled = 1 WHERE id = 1")
        sibling.commit()
    finally:
        sibling.close()

    assert _authoritative(db.config["path"]) == 1, "disable must really be committed"

    fresh = db.fetch_one(_BOT_SQL, (1,))
    assert fresh is not None
    assert fresh["disabled"] == 1, (
        "stale cached disabled=0 bot row survived a remote disable"
    )
