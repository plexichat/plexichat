"""License hot-swaps must emit a forced privileged admin audit write.

``POST /admin/license/apply`` and ``POST /admin/license/check`` mutate
instance-wide entitlement state (features/limits) and record ``license.apply``
/ ``license.check`` rows. Those identifiers used to be absent from
``PRIVILEGE_MUTATING_ACTIONS`` and the route wrote its audit through a bespoke
best-effort ``AdminLogger.log_action`` call wrapped in a swallow-all
try/except, so the row could stay out of the queryable DB audit table and stale
request-scoped admin authorization snapshots were never dropped. These tests
pin the forced DB write through ``log_admin_mutation``.
"""

from __future__ import annotations

import asyncio
import base64
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.api.routes.admin import licensing as licensing_route
from src.core.admin import permissions as perm_core

pytestmark = [pytest.mark.security, pytest.mark.unit]

ADMIN_ID = 42
APPLY_ACTION = "license.apply"
CHECK_ACTION = "license.check"


class _Request:
    client = SimpleNamespace(host="203.0.113.4")


def _valid_body():
    payload = base64.b64encode(b'{"version": "1.0"}').decode("ascii")
    return licensing_route.LicenseKey(license_key=payload)


def _patch_license_state(monkeypatch):
    module = licensing_route.licensing_module
    monkeypatch.setattr(module, "get_instance_id", lambda: "inst-7")
    monkeypatch.setattr(module, "is_valid", lambda: True)
    monkeypatch.setattr(module, "is_free_tier", lambda: False)
    monkeypatch.setattr(
        module, "to_dict", lambda: {"features": {}, "limits": {}}
    )
    monkeypatch.setattr(module, "get_expiry_timestamp", lambda: None)


def test_license_mutation_actions_declared_privileged():
    assert APPLY_ACTION in perm_core.PRIVILEGE_MUTATING_ACTIONS
    assert CHECK_ACTION in perm_core.PRIVILEGE_MUTATING_ACTIONS


def test_apply_license_routes_through_privileged_sink(monkeypatch):
    """A successful hot-swap persists state and emits the privileged action."""
    seen: dict = {}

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

    monkeypatch.setattr(licensing_route, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        licensing_route, "require_admin_permission", lambda request, scope: ADMIN_ID
    )
    monkeypatch.setattr(licensing_route, "log_admin_mutation", fake_sink)
    monkeypatch.setattr(
        licensing_route.licensing_module,
        "apply_license_from_base64",
        lambda raw: {"success": True},
    )
    _patch_license_state(monkeypatch)

    result = asyncio.run(licensing_route.apply_license(_Request(), _valid_body()))

    assert result["applied"] is True
    assert seen, "the shared audit sink was never called"
    assert seen["admin_id"] == ADMIN_ID
    assert seen["action"] == APPLY_ACTION
    assert seen["target_type"] == "license"
    assert seen["details"]["status"] == "success"
    assert seen["details"]["new_license"] == "inst-7"
    assert seen["request"].client.host == "203.0.113.4"


def test_failed_apply_still_emits_privileged_audit(monkeypatch):
    """A rejected hot-swap is audited as failed through the same sink."""
    seen: dict = {}

    def fake_sink(request, admin_id, action, target_type, target_id=None, details=None):
        seen.update(action=action, details=details)
        return True

    monkeypatch.setattr(licensing_route, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        licensing_route, "require_admin_permission", lambda request, scope: ADMIN_ID
    )
    monkeypatch.setattr(licensing_route, "log_admin_mutation", fake_sink)
    monkeypatch.setattr(
        licensing_route.licensing_module,
        "apply_license_from_base64",
        lambda raw: {"success": False, "error": "signature invalid"},
    )
    _patch_license_state(monkeypatch)

    result = asyncio.run(licensing_route.apply_license(_Request(), _valid_body()))

    assert result["applied"] is False
    assert seen["action"] == APPLY_ACTION
    assert seen["details"]["status"] == "failed"
    assert seen["details"]["message"] == "signature invalid"


def test_license_actions_force_db_audit_and_invalidate_caches():
    """Even with DB logging disabled, the license audit row reaches the DB."""
    for action in (APPLY_ACTION, CHECK_ACTION):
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
            assert perm_core.log_admin_action(None, ADMIN_ID, action, "license")
            _, kwargs = get_logger.return_value.log_action.call_args
            assert kwargs["log_to_db"] is True
            assert invalidate.called


def test_license_route_no_longer_uses_bespoke_best_effort_audit():
    source = Path(licensing_route.__file__).read_text(encoding="utf-8")
    assert "from ._audit import log_admin_mutation" in source
    assert "get_admin_logger().log_action(db, entry)" not in source
