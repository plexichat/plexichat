"""A sibling worker's channel-override change must not be masked by our cache.

``Database.fetch_one`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a short TTL. A write committed through
that same instance clears the cache, but a permission change committed by a
sibling worker (another process / another DB handle) cannot invalidate it.

``srv_channel_overrides`` carries channel-access authorization state: the
``allow`` / ``deny`` blobs gate view/send/manage permissions for a member or
role on a channel. ``RolePermissionMixin.get_permissions`` reads the member
override through a cacheable

    fetch_one("SELECT * FROM srv_channel_overrides
               WHERE channel_id = ? AND target_type = 'member' AND target_id = ?")

and feeds it to ``apply_channel_overrides``. A worker that warmed a cached
permissive override before a peer denied the member kept granting channel
access for the rest of the TTL, because the peer's ``UPDATE`` / ``DELETE`` only
cleared the peer's own per-instance query cache.
``srv_channel_overrides`` was absent from ``_AUTH_STATE_TABLES``, so the
authoritative row was not re-read on the gate check.

The fix classifies ``srv_channel_overrides`` as auth state so the authoritative
rows are re-read on every access-gate evaluation. Tests force the stale verdict
into this worker's private cache through the real ``fetch_one`` path and assert
the verdict is current after an independent sqlite handle commits the remote
change.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.auth]

_OVERRIDE_SQL = (
    "SELECT * FROM srv_channel_overrides "
    "WHERE channel_id = ? AND target_type = 'member' AND target_id = ?"
)
_CHANNEL_ID = 262_001
_TARGET_ID = 262_002
_PARAMS = (_CHANNEL_ID, _TARGET_ID)
_CACHE_KEY = f"one:{_OVERRIDE_SQL}:{_PARAMS}"
_PATH_KEY = "path"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "channel_override_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE srv_channel_overrides ("
        "id INTEGER PRIMARY KEY, channel_id INTEGER NOT NULL, "
        "target_type TEXT NOT NULL, target_id INTEGER NOT NULL, "
        "allow TEXT, deny TEXT, updated_at INTEGER)"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _db_path(instance) -> str:
    return instance.config[_PATH_KEY]


def _peer_set_override(path: str, deny: str) -> None:
    """Grant/refuse the channel through an independent handle (sibling worker)."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "DELETE FROM srv_channel_overrides "
            "WHERE channel_id = ? AND target_type = 'member' AND target_id = ?",
            (_CHANNEL_ID, _TARGET_ID),
        )
        conn.execute(
            "INSERT INTO srv_channel_overrides "
            "(id, channel_id, target_type, target_id, allow, deny) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (9_262_001, _CHANNEL_ID, "member", _TARGET_ID, "{}", deny),
        )
        conn.commit()
    finally:
        conn.close()


def _verdict_grants(row) -> bool:
    """Mirror of apply_channel_overrides' member-deny decision."""
    if row is None:
        return True  # no override -> base permissions grant
    deny = row["deny"] or ""
    return "view_channel" not in deny


def test_channel_override_gate_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(_OVERRIDE_SQL) is True
    # Scoping control: an unrelated SELECT stays cacheable.
    assert (
        _query_reads_auth_state("SELECT id FROM soundboard_sounds WHERE id = ?")
        is False
    )


def test_peer_deny_is_not_masked_by_warm_query_cache(db):
    """A cached grant must not keep granting channel access after a peer denies."""
    with db._query_cache_lock:
        db._query_cache.clear()

    _peer_set_override(_db_path(db), "{}")
    warm = db.fetch_one(_OVERRIDE_SQL, _PARAMS)
    assert warm is not None and _verdict_grants(warm)
    # Force the stale grant into this worker's private cache, modelling a
    # gate check made before the peer's deny. A peer has no handle on this
    # per-instance cache.
    db._cache_put(_CACHE_KEY, dict(warm), db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, "non-vacuity: grant verdict cached"

    _peer_set_override(_db_path(db), '{"view_channel": true}')

    # Pre-fix this replays the cached permissive row and keeps granting access.
    fresh = db.fetch_one(_OVERRIDE_SQL, _PARAMS)
    assert not _verdict_grants(fresh), "stale grant survived a sibling-worker deny"


def test_peer_grant_is_not_masked_by_warm_query_cache(db):
    """A cached deny must not keep refusing access after a peer re-grants."""
    with db._query_cache_lock:
        db._query_cache.clear()

    _peer_set_override(_db_path(db), '{"view_channel": true}')
    warm = db.fetch_one(_OVERRIDE_SQL, _PARAMS)
    assert warm is not None and not _verdict_grants(warm)
    _peer_set_override(_db_path(db), "{}")

    fresh = db.fetch_one(_OVERRIDE_SQL, _PARAMS)
    assert _verdict_grants(fresh), "stale deny survived a sibling-worker grant"


def test_channel_override_gate_read_does_not_warm_the_query_cache(db):
    """The fix: the override gate re-reads rows instead of warming its cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_one(_OVERRIDE_SQL, _PARAMS)
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "srv_channel_overrides gate read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_one("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "one:SELECT 1 AS x:None" in db._query_cache
