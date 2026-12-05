"""A sibling worker's sound-permission change must not be masked by this cache.

``Database.fetch_all`` memoises SELECT results in a *per-instance* (in-process)
query cache keyed on SQL + params with a short TTL. A write committed through
that same instance clears the cache, but a grant/deny committed by a sibling
worker (another process / another DB handle) cannot invalidate it.

``soundboard_permissions.can_use`` is an RBAC authorization grant: the rows are
an allow-list that gates whether a member may play a server sound. The
authoritative decision reads them through a cacheable

    fetch_all("SELECT role_id, can_use FROM soundboard_permissions WHERE sound_id = ?")

in ``SoundboardManager._compute_can_use_sound``. A worker that warmed a cached
``can_use = 1`` grant before a peer revoked it kept letting the member play the
sound for the rest of the TTL, because the peer's ``UPDATE ... SET can_use = 0``
only cleared the peer's own per-instance cache. ``soundboard_permissions`` was
absent from ``_AUTH_STATE_TABLES``, so the authoritative row was not re-read on
the gate check.

The fix classifies ``soundboard_permissions`` as auth state so the authoritative
rows are re-read on every access-gate evaluation. Tests force the stale verdict
into this worker's private cache through the real ``fetch_all`` path and assert
the verdict is current after an independent sqlite handle commits the remote
change.
"""

from __future__ import annotations

import sqlite3

import pytest
import utils.config as config
from src.core.database import Database
from src.core.database.core.execution import _query_reads_auth_state

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.soundboard]

PERM_SQL = "SELECT role_id, can_use FROM soundboard_permissions WHERE sound_id = ?"
_SOUND_ID = 992_001
_ROLE_ID = 992_002
_PARAMS = (_SOUND_ID,)
_CACHE_KEY = f"all:{PERM_SQL}:{_PARAMS}"
_PATH_KEY = "path"


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "soundboard_permission_query_cache.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE soundboard_permissions ("
        "id INTEGER PRIMARY KEY, sound_id INTEGER NOT NULL, "
        "role_id INTEGER NOT NULL, can_use INTEGER NOT NULL DEFAULT 1, "
        "UNIQUE(sound_id, role_id))"
    )
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _db_path(instance) -> str:
    return instance.config[_PATH_KEY]


def _peer_set_permission(path: str, can_use: int) -> None:
    """Grant/revoke through an independent handle, modelling a sibling worker."""
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "UPDATE soundboard_permissions SET can_use = ? "
            "WHERE sound_id = ? AND role_id = ?",
            (can_use, _SOUND_ID, _ROLE_ID),
        )
        conn.commit()
    finally:
        conn.close()


def _peer_insert_permission(path: str, can_use: int) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "INSERT INTO soundboard_permissions (id, sound_id, role_id, can_use) "
            "VALUES (?, ?, ?, ?)",
            (9_920_001, _SOUND_ID, _ROLE_ID, can_use),
        )
        conn.commit()
    finally:
        conn.close()


def _authoritative_can_use(path: str) -> int:
    conn = sqlite3.connect(path)
    try:
        row = conn.execute(
            "SELECT can_use FROM soundboard_permissions "
            "WHERE sound_id = ? AND role_id = ?",
            (_SOUND_ID, _ROLE_ID),
        ).fetchone()
        assert row is not None, "peer permission row must exist"
        return int(row[0])
    finally:
        conn.close()


def _verdict_denies(rows) -> bool:
    """Mirror of SoundboardManager._compute_can_use_sound's allow-list logic."""
    return any(not row["can_use"] and int(row["role_id"]) == _ROLE_ID for row in rows)


def test_soundboard_permission_read_is_classified_as_auth_state():
    assert _query_reads_auth_state(PERM_SQL) is True
    # Scoping control: an unrelated soundboard SELECT stays cacheable.
    assert (
        _query_reads_auth_state("SELECT id FROM soundboard_sounds WHERE id = ?")
        is False
    )


def test_peer_revoke_is_not_masked_by_warm_query_cache(db):
    """A cached grant must not keep a member playing after a peer revokes it."""
    with db._query_cache_lock:
        db._query_cache.clear()

    _peer_insert_permission(_db_path(db), 1)
    warm = db.fetch_all(PERM_SQL, _PARAMS)
    assert warm and int(warm[0]["can_use"]) == 1
    # Force the stale grant into this worker's private cache, modelling a
    # play-time gate check made before the peer's revoke. A peer has no handle
    # on this per-instance cache.
    db._cache_put(_CACHE_KEY, warm, db._query_cache_ttl)
    with db._query_cache_lock:
        assert _CACHE_KEY in db._query_cache, "non-vacuity: grant verdict cached"

    _peer_set_permission(_db_path(db), 0)
    assert _authoritative_can_use(_db_path(db)) == 0, "peer revoke must really commit"

    # Pre-fix this replays the cached can_use=1 row and keeps granting play.
    fresh = db.fetch_all(PERM_SQL, _PARAMS)
    assert _verdict_denies(fresh), "stale grant survived a sibling-worker revoke"


def test_peer_grant_is_not_masked_by_warm_query_cache(db):
    """A cached deny must not keep refusing a member after a peer re-grants."""
    with db._query_cache_lock:
        db._query_cache.clear()

    _peer_insert_permission(_db_path(db), 0)
    warm = db.fetch_all(PERM_SQL, _PARAMS)
    assert warm and int(warm[0]["can_use"]) == 0
    _peer_set_permission(_db_path(db), 1)
    assert _authoritative_can_use(_db_path(db)) == 1, "peer grant must really commit"

    fresh = db.fetch_all(PERM_SQL, _PARAMS)
    assert not _verdict_denies(fresh), "stale deny survived a sibling-worker grant"


def test_soundboard_permission_gate_read_does_not_warm_the_query_cache(db):
    """The fix: the permission gate re-reads rows instead of warming its cache."""
    with db._query_cache_lock:
        db._query_cache.clear()

    db.fetch_all(PERM_SQL, _PARAMS)
    with db._query_cache_lock:
        assert _CACHE_KEY not in db._query_cache, (
            "soundboard_permissions gate read must not warm the result cache"
        )

    # A non-auth SELECT remains cacheable -- the fix is scoped, not a global off.
    db.fetch_all("SELECT 1 AS x")
    with db._query_cache_lock:
        assert "all:SELECT 1 AS x:None" in db._query_cache
