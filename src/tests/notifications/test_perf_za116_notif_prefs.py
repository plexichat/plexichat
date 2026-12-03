"""PERF-ZA116: an unchanged notification-preferences save is a no-op.

``SettingsMixin.update_notification_settings`` used to issue an
``UPDATE notif_settings ... updated_at``, delete the ``notif_settings:*``
cache key, and immediately re-read (rebuilding the cache) on every call,
even when the stored values already equalled the requested ones. A client
that re-submits the same preferences on every page load or retry therefore
rewrote the row and rebuilt the cache on every request.

Asserts are scalar (statement counts, invalidation counts, stored values).
"""

from src.core.notifications.models import NotificationLevel
from src.core.notifications.manager import settings as notif_settings_mod


_COLS = (
    "level, dm_notifications, suppress_everyone, suppress_roles, "
    "mobile_push, updated_at"
)


def _install_spies(monkeypatch, db):
    """Count preference-row writes and cache invalidation/rebuild work."""
    original_execute = db.execute
    updates = []

    def execute(sql, params=()):
        if " ".join(str(sql).upper().split()).startswith("UPDATE NOTIF_SETTINGS SET"):
            updates.append(tuple(params))
        return original_execute(sql, params)

    monkeypatch.setattr(db, "execute", execute)

    deletes = []
    original_delete = notif_settings_mod.cache_delete

    def cache_delete(key):
        deletes.append(key)
        return original_delete(key)

    monkeypatch.setattr(notif_settings_mod, "cache_delete", cache_delete)

    sets = []
    original_set = notif_settings_mod.cache_set

    def cache_set(key, value, ttl=None):
        sets.append(key)
        return original_set(key, value, ttl)

    monkeypatch.setattr(notif_settings_mod, "cache_set", cache_set)
    monkeypatch.setattr(notif_settings_mod, "valkey_available", lambda: True)

    return updates, deletes, sets


def test_unchanged_notification_preferences_save_is_noop(
    notification_manager, db, test_user, monkeypatch
):
    uid = test_user.id
    monkeypatch.setattr(notif_settings_mod, "valkey_available", lambda: True)
    wanted = dict(
        level=NotificationLevel.ONLY_MENTIONS,
        dm_notifications=False,
        suppress_everyone=True,
        suppress_roles=False,
        mobile_push=False,
    )
    first = notification_manager.update_notification_settings(uid, **wanted)
    assert first.level == NotificationLevel.ONLY_MENTIONS

    before = db.fetch_one(
        f"SELECT {_COLS} FROM notif_settings WHERE user_id = ? AND server_id IS NULL",
        (uid,),
    )
    assert before is not None

    updates, deletes, sets = _install_spies(monkeypatch, db)

    again = notification_manager.update_notification_settings(uid, **wanted)

    assert updates == [], "unchanged preferences must not rewrite the row"
    assert deletes == [], "unchanged preferences must not evict the cache"
    assert sets == [], "unchanged preferences must not rebuild the cache"
    after = db.fetch_one(
        f"SELECT {_COLS} FROM notif_settings WHERE user_id = ? AND server_id IS NULL",
        (uid,),
    )
    assert after is not None
    assert after["updated_at"] == before["updated_at"], "updated_at must be stable"
    assert again.level == NotificationLevel.ONLY_MENTIONS
    assert again.suppress_everyone is True
    assert again.mobile_push is False


def test_changed_notification_preferences_still_persist_and_evict(
    notification_manager, db, test_user, monkeypatch
):
    uid = test_user.id
    monkeypatch.setattr(notif_settings_mod, "valkey_available", lambda: True)
    notification_manager.update_notification_settings(
        uid, level=NotificationLevel.ONLY_MENTIONS, suppress_everyone=False
    )
    # updated_at has millisecond resolution, so a second write in the same
    # millisecond legitimately leaves it unchanged. Pin the row to an older
    # value first: the update under test must then move it forward, and the
    # assertion no longer depends on scheduler timing.
    db.execute(
        "UPDATE notif_settings SET updated_at = ? "
        "WHERE user_id = ? AND server_id IS NULL",
        (0, uid),
    )

    before = db.fetch_one(
        f"SELECT {_COLS} FROM notif_settings WHERE user_id = ? AND server_id IS NULL",
        (uid,),
    )
    assert before is not None

    updates, deletes, sets = _install_spies(monkeypatch, db)

    result = notification_manager.update_notification_settings(
        uid, level=NotificationLevel.NOTHING, suppress_everyone=True
    )

    assert len(updates) == 1, "a real change must write exactly once"
    assert len(deletes) == 1, "a real change must evict the cache exactly once"
    assert len(sets) >= 1, "a real change must rebuild the cache on the next read"
    assert result.level == NotificationLevel.NOTHING
    assert result.suppress_everyone is True
    after = db.fetch_one(
        f"SELECT {_COLS} FROM notif_settings WHERE user_id = ? AND server_id IS NULL",
        (uid,),
    )
    assert after is not None
    assert after["updated_at"] != before["updated_at"]
