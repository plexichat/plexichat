"""Forcing a username change must emit a forced privileged admin audit write.

``POST /admin/users/{user_id}/force-username-change`` persists account state
(the target is blocked from normal access until they change their username and
the current username may be blacklisted) and records a ``force_username_change``
row. That action identifier used to be absent from
``PRIVILEGE_MUTATING_ACTIONS`` and the route wrote its audit through a bespoke
best-effort ``get_admin_logger().log_user_action`` call wrapped in a swallow-all
try/except, so a disabled DB-audit configuration or a logging failure could
leave no queryable DB row and stale request-scoped admin authorization
snapshots were never dropped. These tests pin the forced write through the
shared ``log_admin_mutation`` sink.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.api.routes.admin.users import lifecycle as lifecycle_route
from src.core.admin import permissions as perm_core

pytestmark = [pytest.mark.security, pytest.mark.unit]

ADMIN_ID = 42
ACTION = "force_username_change"


class _Request:
    client = SimpleNamespace(host="203.0.113.4")


class _Auth:
    def __init__(self):
        self.forced = []

    def force_username_change(self, uid, forced=True):
        self.forced.append((uid, forced))

    def add_banned_username(self, username, reason, admin_id, global_ban):
        raise AssertionError("ban_current is False in this test")


class _Route(lifecycle_route.LifecycleMixin):
    def __init__(self, auth):
        self._auth = auth

    def _parse_user_id(self, user_id):
        return 7

    def _get_auth(self):
        return self._auth

    def _get_db(self):
        return None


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


def test_force_username_change_action_declared_privileged():
    assert ACTION in perm_core.PRIVILEGE_MUTATING_ACTIONS


def test_force_username_change_route_emits_privileged_action(monkeypatch):
    """The route persists account state and emits the privileged action."""
    seen: dict = {}
    auth = _Auth()
    route = _Route(auth)
    forced_calls = []
    monkeypatch.setattr(
        "src.core.admin.force_username_change",
        lambda uid, forced: forced_calls.append((uid, forced)),
    )

    monkeypatch.setattr(lifecycle_route, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        lifecycle_route, "require_admin_permission", lambda request, scope: ADMIN_ID
    )
    monkeypatch.setattr(lifecycle_route, "log_admin_mutation", _fake_sink_factory(seen))

    result = asyncio.run(
        route.admin_force_username_change(
            _Request(), "7", SimpleNamespace(ban_current=False, reason="policy violation")
        )
    )

    assert result.success is True
    assert forced_calls == [(7, True)]
    assert seen, "the shared audit sink was never called"
    assert seen["admin_id"] == ADMIN_ID
    assert seen["action"] == ACTION
    assert seen["target_type"] == "user"
    assert seen["target_id"] == 7
    assert seen["details"] == {"message": "policy violation"}
    assert seen["request"].client.host == "203.0.113.4"


def test_force_username_change_forces_db_audit_and_invalidates_caches():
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


def test_force_username_change_route_no_longer_uses_bespoke_best_effort_audit():
    source = Path(lifecycle_route.__file__).read_text(encoding="utf-8")
    assert "from .._audit import log_admin_mutation" in source
    assert "get_admin_logger().log_user_action" not in source
