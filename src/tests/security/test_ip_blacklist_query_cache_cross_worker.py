"""A sibling worker's temporary-IP-ban renewal must not be masked by our cache.

``IpBlacklistMixin.is_ip_blocked`` resolves the ``auth_ip_blacklist`` row
through ``Database.fetch_one`` and treats a past ``expires_at`` as "lift the
ban" (DELETE via ``unblock_ip``). The query-result cache is keyed on SQL +
params, short-TTL and strictly per ``Database`` instance: a peer worker
renewing the temporary ban (``block_ip`` with a new duration, which rewrites
``expires_at``) cannot invalidate this worker's private cache.
``auth_ip_blacklist`` was absent from ``_AUTH_STATE_TABLES``, so a worker that
cached an already-expired row kept reporting the ban as lifted after a peer
renewed it -- and its expiry-driven DELETE erased the freshly renewed row.

The fix classifies ``auth_ip_blacklist`` as auth state so the authoritative
row is re-read on every check.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state
from src.core.auth.managers.ip_blacklist import IpBlacklistMixin

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

IP = "203.0.113.77"
_LOOKUP_SQL = (
    "SELECT expires_at FROM auth_ip_blacklist "
    "WHERE ip_index = ? OR (ip_index = ? AND ? != '')"
)
_PARAMS = ("idx:" + IP, "legacy:" + IP, "legacy:" + IP)
_CACHE_KEY = f"one:{_LOOKUP_SQL}:{_PARAMS}"
_PAST = 1_000_000
_FUTURE = 4_102_444_400_000  # year 2100 in ms
_NOW = 2_000_000_000_000


class _Crypto:
    def fast_blind_index(self, value, context):
        return f"idx:{value}"

    def legacy_fast_blind_index(self, value, context):
        return f"legacy:{value}"


class _Probe(IpBlacklistMixin):
    def __init__(self, db):
        self._db = db
        self.crypto = _Crypto()

    def _get_timestamp(self):
        return _NOW


@pytest.fixture
def db(tmp_path, monkeypatch):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "auth_ip_blacklist.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE auth_ip_blacklist ("
        "ip_index TEXT PRIMARY KEY, ip_encrypted TEXT, reason TEXT, "
        "reason_encrypted TEXT, blocked_at INTEGER NOT NULL, "
        "blocked_by INTEGER, expires_at INTEGER)"
    )
    instance.execute(
        "INSERT INTO auth_ip_blacklist "
        "(ip_index, ip_encrypted, blocked_at, expires_at) "
        "VALUES (?, 'enc', ?, ?)",
        (_PARAMS[0], _NOW, _PAST),
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    # Isolate the test from the 300s verdict cache / cross-process
    # invalidation: only the per-Database query-result cache is under test.
    monkeypatch.setattr(
        "src.core.auth.managers.ip_blacklist.invalidate_pattern",
        lambda *args, **kwargs: 0,
    )
    yield instance
    instance.close()
    Database.reset()


def _renew_ban_sibling(path: str) -> None:
    """Peer worker renews/extends the temporary IP ban with a fresh deadline."""
    sibling = sqlite3.connect(path)
    try:
        sibling.execute(
            "UPDATE auth_ip_blacklist SET expires_at = ? WHERE ip_index = ?",
            (_FUTURE, _PARAMS[0]),
        )
        sibling.commit()
    finally:
        sibling.close()


def _live_expiry(path: str):
    conn = sqlite3.connect(path)
    try:
        row = conn.execute(
            "SELECT expires_at FROM auth_ip_blacklist WHERE ip_index = ?",
            (_PARAMS[0],),
        ).fetchone()
        return row[0] if row else None
    finally:
        conn.close()


def _is_blocked(probe: _Probe, ip: str) -> bool:
    # Bypass the 300s verdict cache; exercise the underlying DB decision.
    return bool(IpBlacklistMixin.is_ip_blocked.__wrapped__(probe, ip))


def test_ip_ban_lookup_is_classified_as_auth_state():
    assert _query_reads_auth_state(_LOOKUP_SQL) is True
    # Control: the fix is scoped, not a global cache shutdown.
    assert _query_reads_auth_state("SELECT id FROM srv_servers WHERE id = ?") is False


def test_renewed_ip_ban_is_enforced_despite_warm_cache(db):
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

    # A sibling worker renews the temporary IP ban with a fresh future deadline.
    _renew_ban_sibling(db.config["path"])
    assert _live_expiry(db.config["path"]) == _FUTURE, (
        "renewal must really be committed"
    )

    # This worker re-checks. Before the fix it replays the cached expired row,
    # lifts the ban and DELETEs the freshly renewed row (fail-open).
    assert _is_blocked(probe, IP) is True, (
        "renewed temporary IP ban must still be enforced"
    )
    row_expiry = _live_expiry(db.config["path"])
    assert row_expiry == _FUTURE, "the renewed IP-ban row must not be deleted"


def test_ip_ban_lookup_does_not_warm_the_query_cache(db):
    """The fix: authoritative IP-ban reads bypass the per-instance cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_LOOKUP_SQL, _PARAMS)
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "IP-ban authorization read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
