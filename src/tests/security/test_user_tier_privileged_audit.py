"""Changing a user's account tier must emit a forced privileged admin audit write.

``PUT /admin/users/{user_id}/tier`` persists account state (the target's
entitlement tier) and used to record only a best-effort ``record_system_alert``
side-channel event, with no action declared in ``PRIVILEGE_MUTATING_ACTIONS``.
A disabled DB-audit configuration or an alert-pipeline failure could leave no
queryable admin audit row and stale request-scoped admin authorization
snapshots were never dropped. These tests pin the forced write through the
shared ``log_admin_mutation`` sink.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.api.routes.admin.users import management as management_route
from src.core.admin import permissions as perm_core

pytestmark = [pytest.mark.security, pytest.mark.unit]

ADMIN_ID = 42
ACTION = "user.tier.update"


class _Request:
    client = SimpleNamespace(host="203.0.113.4")


class _Self:
    def _parse_user_id(self, user_id):
        return 7


def _fake_sink_factory(seen):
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

    return fake_sink


def test_user_tier_update_action_declared_privileged():
    assert ACTION in perm_core.PRIVILEGE_MUTATING_ACTIONS


def test_user_tier_update_route_emits_privileged_action(monkeypatch):
    """The route persists the tier change and emits the privileged action."""
    seen: dict = {}
    written = []

    def fake_update(uid, tier):
        written.append((uid, tier))
        return True

    monkeypatch.setattr(
        management_route, "check_host_restriction", lambda request: None
    )
    monkeypatch.setattr(
        management_route,
        "require_admin_permission",
        lambda request, scope: ADMIN_ID,
    )
    monkeypatch.setattr(
        management_route, "log_admin_mutation", _fake_sink_factory(seen)
    )
    monkeypatch.setattr("src.core.admin.update_user_tier", fake_update)
    monkeypatch.setattr(
        "src.utils.system_alerts.record_system_alert", lambda *a, **k: None
    )

    result = asyncio.run(
        management_route.ManagementMixin.update_user_tier(
            _Self(), _Request(), "7", SimpleNamespace(tier="premium")
        )
    )

    assert result.success is True
    assert written == [(7, "premium")]
    assert seen, "the shared audit sink was never called"
    assert seen["admin_id"] == ADMIN_ID
    assert seen["action"] == ACTION
    assert seen["target_type"] == "user"
    assert seen["target_id"] == 7
    assert seen["details"] == {"new_tier": "premium"}
    assert seen["request"].client.host == "203.0.113.4"


def test_user_tier_update_forces_db_audit_and_invalidates_caches():
    """Even with DB logging disabled, the audit row reaches the DB."""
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
        assert perm_core.log_admin_action(None, ADMIN_ID, ACTION, "user", 7)
        _, kwargs = get_logger.return_value.log_action.call_args
        assert kwargs["log_to_db"] is True
        assert invalidate.called


def test_user_tier_update_route_wired_to_shared_sink():
    source = Path(management_route.__file__).read_text(encoding="utf-8")
    assert "from .._audit import log_admin_mutation" in source
    assert '"user.tier.update"' in source
    assert "log_admin_mutation(" in source
