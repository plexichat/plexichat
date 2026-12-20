"""compact_messages_enabled must survive every forwarding layer.

``compact_messages_enabled`` is accepted by ``MessagingSettingsUpdateRequest``,
the PATCH allowlist, the repository and ``UserSettingsService``, but the
``MessagingManager`` and module-level wrappers used to omit it. A PATCH from
the client's compact-messages toggle then raised ``TypeError`` (500) and the
setting never persisted.
"""

import inspect

import pytest

from src.core.messaging.manager import MessagingManager


@pytest.mark.messaging
def test_manager_persists_compact_messages_enabled(messaging_manager, test_user):
    settings = messaging_manager.update_user_message_settings(
        test_user.id, compact_messages_enabled=False
    )
    assert settings.compact_messages_enabled is False
    assert (
        messaging_manager.get_user_message_settings(
            test_user.id
        ).compact_messages_enabled
        is False
    )

    settings = messaging_manager.update_user_message_settings(
        test_user.id, compact_messages_enabled=True
    )
    assert settings.compact_messages_enabled is True


@pytest.mark.messaging
def test_module_wrapper_forwards_compact_messages_enabled(monkeypatch):
    from src.core import messaging

    captured = {}

    class _Manager:
        def update_user_message_settings(self, user_id, *args, **kwargs):
            captured["user_id"] = user_id
            captured["args"] = args
            captured["kwargs"] = kwargs
            return object()

    monkeypatch.setattr(messaging, "_get_manager", lambda: _Manager())
    messaging.update_user_message_settings(7, compact_messages_enabled=False)

    # Bind exactly as the manager would receive it, independent of whether the
    # wrapper forwards positionally or by keyword.
    bound = inspect.signature(MessagingManager.update_user_message_settings).bind(
        None, captured["user_id"], *captured["args"], **captured["kwargs"]
    )
    assert bound.arguments["user_id"] == 7
    assert bound.arguments["compact_messages_enabled"] is False


@pytest.mark.messaging
def test_api_allowlist_keys_are_accepted_by_both_wrappers():
    """Every key the PATCH handler forwards must exist on both wrappers."""
    from src.api.routes.users.settings import _MESSAGING_SETTINGS_UPDATE_FIELDS
    from src.core import messaging

    manager_params = inspect.signature(
        MessagingManager.update_user_message_settings
    ).parameters
    module_params = inspect.signature(
        messaging.update_user_message_settings
    ).parameters

    missing = {
        key: where
        for key in _MESSAGING_SETTINGS_UPDATE_FIELDS
        for where, params in (
            ("MessagingManager", manager_params),
            ("src.core.messaging", module_params),
        )
        if key not in params
    }
    assert not missing, f"PATCH allowlist keys not forwarded: {missing}"
