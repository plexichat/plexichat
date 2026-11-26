"""A sibling worker's download-ticket redemption must not be masked by our cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a ~1s TTL. A write committed through that
same instance clears it, but a ticket redeemed by a sibling worker (another
process / another DB handle) cannot invalidate this worker's private cache.

``stash_download_tickets`` carries the single-use ``redeemed_at`` flag that gates
``ItemTicketMixin._ticket_target``. That resolver authenticates the bearer ticket
with a cacheable ``fetch_one("SELECT * FROM stash_download_tickets WHERE token_hash
= ? AND subject_id = ? AND redeemed_at IS NULL AND expires_at > ?")`` and its
result is used directly as the authorization verdict by ``resolve_download_ticket``
(which hands back the media object id used to sign a download URL). A worker that
warmed the row before a sibling redeemed it kept the stale ``redeemed_at IS NULL``
verdict and kept resolving a burned ticket for the rest of the TTL.

The fix classifies ``stash_download_tickets`` as credential state so the
authoritative row is re-read on every resolution. The tests force the stale entry
in, redeem through an independent sqlite handle, and assert the dead ticket no
longer resolves on the worker that held the warm cache entry.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security]

# Exact SQL projection (and whitespace) used by ItemTicketMixin._ticket_target.
_TICKET_SQL = (
    "SELECT * FROM stash_download_tickets WHERE token_hash = ? "
    "AND subject_id = ? AND redeemed_at IS NULL AND expires_at > ?"
)
_TOKEN_HASH = "b" * 64
_SUBJECT_ID = 991_002
_TICKET_ID = 991_004
_NOW = 1_700_000_000_000
_TICKET_PARAMS = (_TOKEN_HASH, _SUBJECT_ID, _NOW)
_CACHE_KEY = f"one:{_TICKET_SQL}:{_TICKET_PARAMS}"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "download_ticket_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE stash_download_tickets ("
        "id INTEGER PRIMARY KEY, item_id INTEGER NOT NULL, version_id INTEGER, "
        "subject_id INTEGER NOT NULL, share_link_id INTEGER, "
        "token_hash TEXT NOT NULL UNIQUE, expires_at INTEGER NOT NULL, "
        "redeemed_at INTEGER, created_at INTEGER NOT NULL)"
    )
    instance.execute(
        "INSERT INTO stash_download_tickets "
        "(id, item_id, version_id, subject_id, share_link_id, token_hash, "
        "expires_at, redeemed_at, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            _TICKET_ID,
            991_001,
            None,
            _SUBJECT_ID,
            None,
            _TOKEN_HASH,
            _NOW + 300_000,
            None,
            _NOW,
        ),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _authoritative(path: str):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT redeemed_at FROM stash_download_tickets WHERE id = ?",
            (_TICKET_ID,),
        ).fetchone()[0]
    finally:
        conn.close()


def test_download_ticket_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_TICKET_SQL) is True
    # Control: the classification stays scoped to credential/revocation state.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_sibling_redemption_is_not_masked_by_warm_query_cache(db):
    """A cached redeemed_at IS NULL row must not survive a sibling redemption."""
    with db._query_cache_lock:
        db._query_cache.clear()

    warm = db.fetch_one(_TICKET_SQL, _TICKET_PARAMS)
    assert warm is not None
    assert warm["redeemed_at"] is None

    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, (
            "non-vacuity: stale unredeemed ticket row must be cached"
        )

    # A sibling worker redeems the single-use ticket through its OWN handle.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "UPDATE stash_download_tickets SET redeemed_at = ? "
            "WHERE id = ? AND redeemed_at IS NULL",
            (_NOW + 1, _TICKET_ID),
        )
        sibling.commit()
    finally:
        sibling.close()

    assert _authoritative(db.config["path"]) is not None, (
        "redemption must really be committed"
    )

    fresh = db.fetch_one(_TICKET_SQL, _TICKET_PARAMS)
    assert fresh is None, (
        "stale cached redeemed_at IS NULL ticket survived a sibling-worker redemption"
    )


def test_download_ticket_read_does_not_warm_the_query_cache(db):
    """The fix: ticket authorization reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_TICKET_SQL, _TICKET_PARAMS)
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "download-ticket read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
