"""A global preference change must invalidate INHERITED per-server cache rows.

``get_notification_settings(user_id, server_id)`` prefers the per-server row
but INHERITS the global row when the user has no server-specific setting, and
caches the resolved result under the per-server key for 60s. ``update_notification_settings``
only evicted the exact key of the scope it wrote, so after a global change the
per-server entries kept serving the OLD global values for their whole TTL: a
user who globally opted out of ``@everyone`` pings or disabled ``mobile_push``
could still receive them in any server whose settings had been read in the
last minute. A write must invalidate every cached entry derived from it.

The fake cache below is a plain dict so the assertions are about key
bookkeeping, not Valkey.
"""

import fnmatch

import pytest

from src.core.notifications.manager import settings as notif_settings_mod
from src.core.notifications.manager.settings import (
    _notification_settings_cache_key,
)
from src.core.notifications.models import NotificationLevel

pytestmark = [pytest.mark.notifications, pytest.mark.unit]


class _FakeCache:
    def __init__(self):
        self.store = {}
        self.invalidated = []

    def get(self, key):
        return self.store.get(key)

    def set(self, key, value, ttl=None):
        self.store[key] = value
        return True

    def delete(self, key):
        return self.store.pop(key, None) is not None

    def invalidate_pattern(self, pattern):
        self.invalidated.append(pattern)
        matched = [key for key in self.store if fnmatch.fnmatchcase(key, pattern)]
        for key in matched:
            del self.store[key]
        return len(matched)


@pytest.fixture
def fake_cache(monkeypatch):
    cache = _FakeCache()
    monkeypatch.setattr(notif_settings_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(notif_settings_mod, "cache_get", cache.get)
    monkeypatch.setattr(notif_settings_mod, "cache_set", cache.set)
    monkeypatch.setattr(notif_settings_mod, "cache_delete", cache.delete)
    monkeypatch.setattr(
        notif_settings_mod,
        "invalidate_pattern",
        cache.invalidate_pattern,
        raising=False,
    )
    return cache


def test_global_update_evicts_inherited_server_scope_cache(
    notification_manager, test_user, fake_cache
):
    server_id = 987654321
    uid = test_user.id
    server_key = _notification_settings_cache_key(uid, server_id)

    # Prime the per-server cache with INHERITED global values (no server row).
    inherited = notification_manager.get_notification_settings(uid, server_id)
    assert inherited.level == NotificationLevel.ALL_MESSAGES
    assert inherited.suppress_everyone is False
    assert server_key in fake_cache.store, "server-scope read must be cached"

    notification_manager.update_notification_settings(
        uid, level=NotificationLevel.NOTHING, suppress_everyone=True
    )

    assert server_key not in fake_cache.store, (
        "a global preference change must evict per-server entries that merely "
        "inherited the old global values"
    )
    refreshed = notification_manager.get_notification_settings(uid, server_id)
    assert refreshed.level == NotificationLevel.NOTHING
    assert refreshed.suppress_everyone is True


def test_server_scoped_update_keeps_other_scopes_cached(
    notification_manager, test_user, fake_cache
):
    """Invalidation stays scoped to the affected user, not the whole prefix."""
    uid = test_user.id
    other_user_key = _notification_settings_cache_key(uid + 1, 42)
    fake_cache.store[other_user_key] = {
        "user_id": uid + 1,
        "server_id": 42,
        "level": NotificationLevel.ALL_MESSAGES.value,
        "dm_notifications": True,
        "suppress_everyone": False,
        "suppress_roles": False,
        "mobile_push": True,
    }

    notification_manager.update_notification_settings(
        uid, level=NotificationLevel.ONLY_MENTIONS
    )

    assert other_user_key in fake_cache.store, (
        "an unrelated user's cached settings must not be evicted"
    )
    assert all(
        pattern.startswith(f"notif_settings:{uid}:")
        for pattern in fake_cache.invalidated
    )
