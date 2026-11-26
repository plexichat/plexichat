"""Cross-worker tuning updates must emit a forced admin audit write.

``PATCH /admin/dashboard/cross-worker-tuning`` persists platform-wide poll-loop
tuning state (``update_poll_tuning``) and records a
``cross_worker_tuning_update`` row through ``log_admin_mutation``. That action
identifier used to be absent from ``PRIVILEGE_MUTATING_ACTIONS`` and the route
wrote its audit through a best-effort, config-gated direct ``log_action`` call,
so the row could stay out of the queryable DB audit table and stale
request-scoped admin authorization snapshots were never dropped. These tests
pin the forced DB write.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.api.routes.admin import dashboard as dashboard_route
from src.core.admin import permissions as perm_core

pytestmark = [pytest.mark.security, pytest.mark.unit]

ADMIN_ID = 42
ACTION = "cross_worker_tuning_update"


class _Request:
    client = SimpleNamespace(host="203.0.113.4")


def test_cross_worker_tuning_action_declared_privileged():
    assert ACTION in perm_core.PRIVILEGE_MUTATING_ACTIONS


def test_cross_worker_tuning_route_emits_privileged_action(monkeypatch):
    """The tuning mutation persists state and emits the privileged action."""
    import src.api.websocket as ws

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

    def fake_get_tuning():
        return {"poll_interval_sec": 1.0}

    def fake_update(updates):
        written.update(updates)
        return {**fake_get_tuning(), **updates}

    monkeypatch.setattr(dashboard_route, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        dashboard_route, "require_admin_permission", lambda request, scope: ADMIN_ID
    )
    monkeypatch.setattr(dashboard_route, "log_admin_mutation", fake_sink)
    monkeypatch.setattr(ws, "get_poll_tuning", fake_get_tuning)
    monkeypatch.setattr(ws, "update_poll_tuning", fake_update)

    body = dashboard_route._TuningPatch(poll_interval_sec=0.25)
    result = asyncio.run(dashboard_route.patch_cross_worker_tuning(_Request(), body))

    assert result["poll_interval_sec"] == 0.25
    assert written == {"poll_interval_sec": 0.25}
    assert seen, "the audit sink was never called for the tuning mutation"
    assert seen["admin_id"] == ADMIN_ID
    assert seen["action"] == ACTION
    assert seen["target_type"] == "system"
    assert seen["details"] == {"poll_interval_sec": {"old": 1.0, "new": 0.25}}
    assert seen["request"].client.host == "203.0.113.4"


def test_cross_worker_tuning_update_forces_db_audit_and_invalidates_caches():
    """Even with DB logging disabled, the tuning audit row reaches the DB."""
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
        assert perm_core.log_admin_action(None, ADMIN_ID, ACTION, "system")
        _, kwargs = get_logger.return_value.log_action.call_args
        assert kwargs["log_to_db"] is True
        assert invalidate.called
