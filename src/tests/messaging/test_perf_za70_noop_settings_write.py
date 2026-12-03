"""PERF-ZA70: a repeated identical message-settings save must be work-free.

Before the fix, ``update_message_settings`` rewrote the unchanged row, evicted
the cached ``msg_settings`` value and then re-read/re-cached the same row on
every call. These tests bound that work: a no-op save must perform no DB write
and no cache invalidation, while a genuine change must still do both.
"""

import pytest

pytestmark = pytest.mark.unit


@pytest.fixture
def settings_service(db, test_user):
    from src.core.messaging.services.user_settings import UserSettingsService

    svc = UserSettingsService(db)
    # Seed a persisted row at the defaults so an argument-free update is a
    # no-op (a missing row still legitimately needs to be created).
    svc._repo.create_message_settings(test_user.id)
    return svc


def test_noop_settings_save_skips_write_invalidate_and_recompute(
    settings_service, test_user
):
    svc = settings_service
    uid = test_user.id
    writes = []
    invalidations = []

    orig_update = svc._repo.update_message_settings
    orig_create = svc._repo.create_message_settings
    orig_invalidate = svc._cache_invalidate

    def counted_update(*args, **kwargs):
        writes.append("update")
        return orig_update(*args, **kwargs)

    def counted_create(*args, **kwargs):
        writes.append("create")
        return orig_create(*args, **kwargs)

    def counted_invalidate(key):
        invalidations.append(key)
        return orig_invalidate(key)

    svc._repo.update_message_settings = counted_update
    svc._repo.create_message_settings = counted_create
    svc._cache_invalidate = counted_invalidate

    result = svc.update_message_settings(uid)

    # Bounded work: a repeated identical save rewrites nothing and does not
    # invalidate (and therefore does not rebuild) the derived settings cache.
    assert writes == [], "no-op save performed DB writes: %r" % (writes,)
    assert invalidations == [], "no-op save invalidated cache: %r" % (invalidations,)
    assert result.allow_dms_from == "everyone"
    assert result.read_receipts_enabled is True


def test_changed_settings_save_still_writes_and_invalidates(
    settings_service, test_user
):
    svc = settings_service
    uid = test_user.id
    writes = []
    invalidations = []

    orig_update = svc._repo.update_message_settings
    orig_invalidate = svc._cache_invalidate

    def counted_update(*args, **kwargs):
        writes.append("update")
        return orig_update(*args, **kwargs)

    def counted_invalidate(key):
        invalidations.append(key)
        return orig_invalidate(key)

    svc._repo.update_message_settings = counted_update
    svc._cache_invalidate = counted_invalidate

    result = svc.update_message_settings(uid, read_receipts_enabled=False)

    assert writes == ["update"]
    assert invalidations == [("msg_settings", uid)]
    assert result.read_receipts_enabled is False
