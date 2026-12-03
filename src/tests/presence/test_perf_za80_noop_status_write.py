"""PERF-ZA80: a repeated identical presence-status save must be work-free.

Before the fix ``set_status`` rewrote the unchanged row, forced an uncached
full presence re-read and reseeded the cache on every call. These tests bound
that work: a no-op save performs no status-row rewrite and no forced cache
rehydrate, while a genuine transition still does both.
"""

import pytest

from src.core.presence.models import UserStatus

pytestmark = pytest.mark.unit


@pytest.fixture
def seeded_user(fresh_users):
    user, _other, presence = fresh_users
    # Land on a real persisted row so a repeated save is a genuine no-op.
    presence.set_status(user.id, UserStatus.ONLINE)
    return user, presence


def _count_work(presence):
    writes = []
    uncached_reads = []
    orig_execute = presence._db.execute
    orig_get = presence.get_presence

    def counted_execute(sql, params=()):
        if "update pres_presence set status" in sql.lower():
            writes.append(sql)
        return orig_execute(sql, params)

    def counted_get(user_id, use_cache=True):
        if not use_cache:
            uncached_reads.append(user_id)
        return orig_get(user_id, use_cache=use_cache)

    presence._db.execute = counted_execute
    presence.get_presence = counted_get
    return writes, uncached_reads, (orig_execute, orig_get)


def test_noop_status_save_skips_status_write_and_cache_rehydrate(seeded_user):
    user, presence = seeded_user
    writes, uncached, originals = _count_work(presence)
    try:
        result = presence.set_status(user.id, UserStatus.ONLINE)
    finally:
        presence._db.execute, presence.get_presence = originals

    assert writes == [], "no-op status save rewrote the row: %r" % writes
    assert uncached == [], "no-op status save forced a cache rehydrate: %r" % uncached
    assert result.status == UserStatus.ONLINE


def test_changed_status_save_still_writes_and_rehydrates(seeded_user):
    user, presence = seeded_user
    writes, uncached, originals = _count_work(presence)
    try:
        result = presence.set_status(user.id, UserStatus.IDLE)
    finally:
        presence._db.execute, presence.get_presence = originals

    assert len(writes) == 1, "status transition did not rewrite the row"
    assert uncached == [user.id], "status transition did not rehydrate the cache"
    assert result.status == UserStatus.IDLE
