"""Toggling the global automod config must emit a forced admin audit write.

``PUT /admin/automod/config`` persists platform-wide state (``config.set``)
and records a ``config.update`` row through ``log_admin_mutation``.  That
action identifier used to be absent from ``PRIVILEGE_MUTATING_ACTIONS``, so
``log_admin_action`` honoured file-only audit configuration: the toggle could
stay out of the queryable DB audit table and stale request-scoped admin
authorization snapshots were never dropped.  These tests pin the forced DB
write.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.api.routes.admin import moderation as moderation_route
from src.core.admin import permissions as perm_core

pytestmark = [pytest.mark.security, pytest.mark.unit]

ADMIN_ID = 42
ACTION = "config.update"


class _Request:
    client = SimpleNamespace(host="203.0.113.4")


def test_automod_config_action_declared_privileged():
    assert ACTION in perm_core.PRIVILEGE_MUTATING_ACTIONS


def test_automod_config_route_emits_privileged_action(monkeypatch):
    """The config toggle persists state and emits the privileged action."""
    seen: dict[str, object] = {}
    written: dict[str, object] = {}

    def fake_sink(request, admin_id, action, target_type, target_id=None, details=None):
        seen.update(
            request=request,
            admin_id=admin_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details,
        )
        return True

    monkeypatch.setattr(moderation_route, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        moderation_route, "require_admin_permission", lambda request, scope: ADMIN_ID
    )
    monkeypatch.setattr(moderation_route, "log_admin_mutation", fake_sink)
    monkeypatch.setattr(
        moderation_route.config,
        "get",
        lambda key, default=None: (
            {"enabled": True, "ai": {}} if key == "automod" else default
        ),
    )
    monkeypatch.setattr(
        moderation_route.config, "set", lambda key, value: written.update({key: value})
    )

    from src.core import automod

    monkeypatch.setattr(automod, "reload_config", lambda: None)

    body = SimpleNamespace(enabled=False, ai=None)
    result = asyncio.run(moderation_route.update_automod_config(body, _Request()))

    assert result.enabled is False
    assert written["automod"]["enabled"] is False
    assert seen, "the audit sink was never called for the config toggle"
    assert seen["admin_id"] == ADMIN_ID
    assert seen["action"] == ACTION
    assert seen["target_type"] == "config"
    assert seen["details"] == {
        "config_key": "automod",
        "enabled": False,
        "ai_keys_changed": [],
    }
    assert seen["request"].client.host == "203.0.113.4"


def test_config_update_forces_db_audit_and_invalidates_caches():
    """Even with DB logging disabled, the toggle's audit row reaches the DB."""
    assert ACTION in perm_core.PRIVILEGE_MUTATING_ACTIONS
    with (
        patch(
            "utils.config.get",
            return_value={
                "admin_ui": {
                    "audit": {"log_to_file": False, "log_to_database": False}
                }
            },
        ),
        patch("src.core.admin.logging.get_admin_logger") as get_logger,
        patch("src.core.admin.logging.AdminLogEntry", MagicMock()),
        patch.object(perm_core, "invalidate_admin_permission_caches") as invalidate,
    ):
        get_logger.return_value.log_action.return_value = True
        assert perm_core.log_admin_action(None, ADMIN_ID, ACTION, "config")
        _, kwargs = get_logger.return_value.log_action.call_args
        assert kwargs["log_to_db"] is True
        assert invalidate.called
