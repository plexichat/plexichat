"""A partial notification-settings update must not reset other preferences.

``SettingsMixin.update_notification_settings`` accepts ``**kwargs`` but used
to fill every omitted field from the permissive defaults. A caller toggling a
single switch (e.g. mobile push) therefore silently cleared the user's
``@everyone``/``@here`` and role-mention suppressions, the DM opt-out and the
notification level -- re-enabling exactly the notifications the user had
muted. A fresh per-server row had the same problem in the other direction: it
shadowed the global row with defaults instead of inheriting it, while the
fan-out resolves a missing per-server row from the global one.
"""

from src.core.notifications.models import NotificationLevel


def test_partial_global_update_preserves_other_preferences(
    notification_manager, test_user
):
    notification_manager.update_notification_settings(
        test_user.id,
        level=NotificationLevel.NOTHING,
        dm_notifications=False,
        suppress_everyone=True,
        suppress_roles=True,
        mobile_push=False,
    )

    updated = notification_manager.update_notification_settings(
        test_user.id, mobile_push=True
    )

    assert updated.mobile_push is True
    assert updated.level == NotificationLevel.NOTHING
    assert updated.dm_notifications is False
    assert updated.suppress_everyone is True
    assert updated.suppress_roles is True

    # The stored row (not just the returned object) keeps the preferences.
    stored = notification_manager.get_notification_settings(test_user.id)
    assert stored.level == NotificationLevel.NOTHING
    assert stored.suppress_everyone is True
    assert stored.suppress_roles is True
    assert stored.dm_notifications is False


def test_partial_per_server_update_inherits_global_suppression(
    notification_manager, test_user, test_server
):
    server, _owner = test_server
    notification_manager.update_notification_settings(
        test_user.id,
        level=NotificationLevel.ONLY_MENTIONS,
        dm_notifications=False,
        suppress_everyone=True,
        suppress_roles=True,
    )

    per_server = notification_manager.update_notification_settings(
        test_user.id, server_id=server.id, mobile_push=False
    )

    assert per_server.server_id == server.id
    assert per_server.mobile_push is False
    # A new per-server row must inherit, not reset, the global preferences.
    assert per_server.suppress_everyone is True
    assert per_server.suppress_roles is True
    assert per_server.dm_notifications is False
    assert per_server.level == NotificationLevel.ONLY_MENTIONS

    # The global row is untouched by the per-server write.
    global_settings = notification_manager.get_notification_settings(test_user.id)
    assert global_settings.mobile_push is True
    assert global_settings.suppress_everyone is True


def test_explicit_fields_still_override_stored_values(notification_manager, test_user):
    notification_manager.update_notification_settings(
        test_user.id,
        level=NotificationLevel.ALL_MESSAGES,
        suppress_everyone=False,
    )

    updated = notification_manager.update_notification_settings(
        test_user.id, level=NotificationLevel.NOTHING, suppress_everyone=True
    )

    assert updated.level == NotificationLevel.NOTHING
    assert updated.suppress_everyone is True
