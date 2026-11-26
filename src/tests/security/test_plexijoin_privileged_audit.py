"""PlexiJoin federation admin mutations must emit forced privileged audit writes.

The create/delete/approve/deny admin routes persist cross-instance federation
state but used to record their audit only through a bespoke best-effort
``AdminLogger`` call injected into ``PlexiJoinManager``, with no action declared
in ``PRIVILEGE_MUTATING_ACTIONS``. A disabled DB-audit configuration or a
logging failure could leave no queryable admin audit row and stale request-
scoped admin authorization snapshots were never dropped. These tests pin the
forced writes through the shared ``log_admin_mutation`` sink.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.api.routes.admin import plexijoin as plexijoin_route
from src.core.admin import permissions as perm_core

pytestmark = [pytest.mark.security, pytest.mark.unit]

ADMIN_ID = 42
ACTIONS = (
    "plexijoin.create",
    "plexijoin.delete",
    "plexijoin.approve_request",
    "plexijoin.deny_request",
)


class _Request:
    client = SimpleNamespace(host="203.0.113.4")
    headers = {"user-agent": "test-ua"}


class _Manager:
    def approve_request(self, request_id, admin_id, ip_address, user_agent):
        return {
            "id": request_id,
            "remote_instance_id": "remote-1",
            "remote_url": "https://example.com",
            "requested_by": "peer",
            "note": None,
            "status": "approved",
            "requested_at": 1,
            "reviewed_at": 2,
            "reviewed_by": admin_id,
        }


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


def test_plexijoin_actions_declared_privileged():
    for action in ACTIONS:
        assert action in perm_core.PRIVILEGE_MUTATING_ACTIONS


def test_plexijoin_approve_request_emits_privileged_action(monkeypatch):
    """Approving an inbound request persists state and emits the privileged action."""
    seen: dict = {}
    monkeypatch.setattr(
        plexijoin_route, "check_host_restriction", lambda request: None
    )
    monkeypatch.setattr(
        plexijoin_route,
        "require_admin_permission",
        lambda request, scope: ADMIN_ID,
    )
    monkeypatch.setattr(
        plexijoin_route,
        "_get_plexijoin_manager",
        lambda request, require_encryption=True: _Manager(),
    )
    monkeypatch.setattr(
        plexijoin_route, "log_admin_mutation", _fake_sink_factory(seen)
    )

    result = asyncio.run(plexijoin_route.approve_request(_Request(), 99))

    assert result["success"] is True
    assert seen, "the shared audit sink was never called"
    assert seen["admin_id"] == ADMIN_ID
    assert seen["action"] == "plexijoin.approve_request"
    assert seen["target_type"] == "inbound_request"
    assert seen["target_id"] == 99
    assert seen["details"] == {"remote_instance_id": "remote-1"}
    assert seen["request"].client.host == "203.0.113.4"


@pytest.mark.parametrize("action", ACTIONS)
def test_plexijoin_action_forces_db_audit_and_invalidates_caches(action):
    """Even with DB logging disabled, the privileged row and cache drop fire."""
    assert action in perm_core.PRIVILEGE_MUTATING_ACTIONS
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
        assert perm_core.log_admin_action(None, ADMIN_ID, action, "connection", 7)
        _, kwargs = get_logger.return_value.log_action.call_args
        assert kwargs["log_to_db"] is True, action
        assert invalidate.called, action


def test_plexijoin_routes_wired_to_shared_sink():
    source = Path(plexijoin_route.__file__).read_text(encoding="utf-8")
    assert "from ._audit import log_admin_mutation" in source
    for action in ACTIONS:
        assert f'"{action}"' in source
    assert source.count("log_admin_mutation(") >= 4
