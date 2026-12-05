"""Regression: the per-client sound cooldown memo stays bounded.

``_client_local_cooldowns`` is keyed by ``(user_id, sound_id)`` and written on
every play. As a plain dict it kept one entry per distinct pair for the whole
process lifetime. The authoritative cooldown lives in the DB, so bounding the
memo as an LRU costs at most one extra read on a miss and never weakens the
cooldown check.
"""

import pytest

from src.core.bounded_lru import BoundedLRU
from src.core.soundboard.manager import (
    SoundboardManager,
    _CLIENT_LOCAL_COOLDOWN_MAX_BYTES,
    _CLIENT_LOCAL_COOLDOWN_MAX_ENTRIES,
    _CLIENT_LOCAL_COOLDOWN_TTL_SECONDS,
)

pytestmark = pytest.mark.unit

NOW = 1_700_000_000_000


class _DB:
    """Double for the authoritative cooldown table."""

    def __init__(self):
        self.rows = {}
        self.writes = 0

    def execute(self, sql, params=()):
        self.writes += 1
        if "soundboard_user_cooldowns" in sql:
            uid, sid, _srv, ts = params
            self.rows[(uid, sid)] = ts

        class _Result:
            rowcount = 1

        return _Result()

    def fetch_one(self, sql, params=()):
        if "soundboard_user_cooldowns" in sql:
            key = tuple(params)
            ts = self.rows.get(key)
            return {"last_play_at": ts} if ts is not None else None
        return None


class _Manager(SoundboardManager):
    def __init__(self, db):
        self._db = db
        self._client_local_cooldowns = BoundedLRU(
            max_entries=_CLIENT_LOCAL_COOLDOWN_MAX_ENTRIES,
            max_bytes=_CLIENT_LOCAL_COOLDOWN_MAX_BYTES,
            ttl_seconds=_CLIENT_LOCAL_COOLDOWN_TTL_SECONDS,
        )

    def _get_timestamp(self):
        return NOW


def _manager():
    db = _DB()
    return _Manager(db), db


def test_cooldown_memo_is_a_bounded_lru():
    cap = _CLIENT_LOCAL_COOLDOWN_MAX_ENTRIES
    m, db = _manager()
    for i in range(cap * 2):
        m._set_cooldown(i, 1000 + i, 1)

    stats = m._client_local_cooldowns.stats()
    assert stats["size"] <= cap
    assert stats["size"] == cap
    assert stats["max_entries"] == cap
    assert stats["evictions"] >= cap
    assert db.writes == cap * 2

    # LRU, not a blanket clear: newest survives, oldest is gone.
    newest = (cap * 2 - 1, 1000 + cap * 2 - 1)
    assert newest in m._client_local_cooldowns
    assert (0, 1000) not in m._client_local_cooldowns


def test_evicted_local_entry_still_enforced_by_db():
    m, db = _manager()
    m._set_cooldown(7, 2000, 1)
    assert m._check_cooldown(7, 2000, 60) == 60

    # Flood the memo past its cap so the original pair is evicted locally.
    cap = _CLIENT_LOCAL_COOLDOWN_MAX_ENTRIES
    for i in range(cap + 5):
        m._set_cooldown(10_000 + i, 30_000 + i, 1)
    assert (7, 2000) not in m._client_local_cooldowns

    # The DB row is authoritative: eviction never shortens a cooldown.
    assert m._check_cooldown(7, 2000, 60) == 60
