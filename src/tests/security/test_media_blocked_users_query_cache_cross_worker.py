"""A sibling worker's temporary-upload-ban renewal must not be masked by our cache.

``BlockingMixin.is_user_blocked`` resolves the ``media_blocked_users`` row
through ``Database.fetch_one`` and treats a past ``expires_at`` as "lift the
ban" (DELETE). The query-result cache is keyed on SQL + params, has a short TTL
and is strictly per ``Database`` instance: a peer worker renewing the temporary
ban (``block_user`` with a new duration, which rewrites ``expires_at``) cannot
invalidate this worker's private cache. ``media_blocked_users`` was absent from
``_AUTH_STATE_TABLES``, so a worker that cached an already-expired row kept
reporting the ban as lifted after a peer renewed it -- and its expiry-driven
DELETE erased the freshly renewed row.

The fix classifies ``media_blocked_users`` as auth state so the authoritative
row is re-read on every check.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state
from src.core.media.deduplication.blocking import BlockingMixin

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

USER_ID = 4242
_LOOKUP_SQL = (
    "SELECT reason, expires_at FROM media_blocked_users WHERE user_id = ?"
)
_PARAMS = (USER_ID,)
_CACHE_KEY = f"one:{_LOOKUP_SQL}:{_PARAMS}"
_PAST = 1_000_000
_FUTURE = 4_102_444_400_000  # year 2100 in ms


class _Probe(BlockingMixin):
    __slots__ = ("_db", "_config")

    def __init__(self, db):
        self._db = db
        self._config = {}


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "media_blocked_users.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE media_blocked_users ("
        "id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "user_id INTEGER NOT NULL UNIQUE, "
        "reason TEXT, blocked_at INTEGER, blocked_by INTEGER, "
        "expires_at INTEGER)"
    )
    instance.execute(
        "INSERT INTO media_blocked_users (user_id, reason, expires_at) "
        "VALUES (?, 'spam', ?)",
        (USER_ID, _PAST),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _renew_ban_sibling(path: str) -> None:
    """Peer worker renews/extends the temporary ban with a fresh deadline."""
    sibling = sqlite3.connect(path)
    try:
        sibling.execute(
            "UPDATE media_blocked_users SET expires_at = ?, reason = ? "
            "WHERE user_id = ?",
            (_FUTURE, "spam-renewed", USER_ID),
        )
        sibling.commit()
    finally:
        sibling.close()


def _live_row(path: str):
    conn = sqlite3.connect(path)
    try:
        return conn.execute(
            "SELECT reason, expires_at FROM media_blocked_users WHERE user_id = ?",
            (USER_ID,),
        ).fetchone()
    finally:
        conn.close()


def test_temp_ban_lookup_is_classified_as_auth_state():
    assert _query_reads_auth_state(_LOOKUP_SQL) is True
    # Control: the fix is scoped, not a global cache shutdown.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_renewed_ban_is_enforced_despite_warm_cache(db):
    """A cached expired row must not survive a sibling-worker ban renewal."""
    probe = _Probe(db)
    with db._query_cache_lock:
        db._query_cache.clear()

    # Model an earlier decision on this worker: the stale, expired row is
    # cached after a cacheable fetch_one. A peer renewal has no handle on it.
    stale = db.fetch_one(_LOOKUP_SQL, _PARAMS)
    assert stale is not None and stale["expires_at"] == _PAST
    db._cache_put(_CACHE_KEY, dict(stale), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, "non-vacuity: stale row must be cached"

    # A sibling worker renews the temporary ban with a fresh future deadline.
    _renew_ban_sibling(db.config["path"])
    live = _live_row(db.config["path"])
    assert live is not None and live[1] == _FUTURE, "renewal must really be committed"

    # This worker re-checks. Before the fix it replays the cached expired row,
    # lifts the ban and deletes the freshly renewed row (fail-open).
    blocked, _reason = probe.is_user_blocked(USER_ID)
    assert blocked is True, "renewed temporary ban must still be enforced"
    row = _live_row(db.config["path"])
    assert row is not None, "the renewed ban row must not be deleted"
    assert row[1] == _FUTURE


def test_temp_ban_lookup_does_not_warm_the_query_cache(db):
    """The fix: authoritative ban-state reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_LOOKUP_SQL, _PARAMS)
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "temporary-ban authorization read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
