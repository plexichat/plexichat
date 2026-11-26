"""Minting an emergency migration override must emit a forced admin audit write.

``POST /admin/migrations/emergency-override`` mints an approval-gated
migration delay-bypass credential (a live token persisted in the DB). It used
to leave only a plain ``logger.warning`` line: no admin audit row, and its
action identifier was absent from ``PRIVILEGE_MUTATING_ACTIONS`` so even a
hypothetical audit call would have respected file-only logging and kept stale
admin authorization snapshots. These tests pin the forced audit write.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.api.routes.admin import migrations as migrations_route
from src.core.admin import permissions as perm_core

pytestmark = [pytest.mark.security, pytest.mark.unit]

ADMIN_ID = 42
ACTION = "migrations.emergency_override"
TOKEN = "jtest-token-value"
REASON = "recover from delayed migration"


class _Request:
    client = SimpleNamespace(host="203.0.113.4")


class _Body:
    reason = REASON
    expires_minutes = 30


class _Tracker:
    def __init__(self):
        self.calls: list[tuple[str, int]] = []

    def generate_emergency_override(self, reason, expires_minutes=30):
        self.calls.append((reason, expires_minutes))
        return TOKEN


class _Manager:
    def __init__(self):
        self.tracker = _Tracker()


def test_emergency_override_emits_audit_after_credential_mint(monkeypatch):
    """A successful mint reaches the shared sink with actor/target/reason."""
    seen: dict[str, object] = {}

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

    monkeypatch.setattr(migrations_route, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        migrations_route, "require_admin_permission", lambda request, scope: ADMIN_ID
    )
    monkeypatch.setattr(
        migrations_route, "require_approved_request", lambda action, **kwargs: None
    )
    monkeypatch.setattr(migrations_route, "log_admin_mutation", fake_sink)

    manager = _Manager()
    result = asyncio.run(
        migrations_route.generate_emergency_override(_Request(), _Body(), manager)
    )

    assert result.token == TOKEN
    assert manager.tracker.calls == [(REASON, 30)]
    assert seen, "the audit sink was never called for a successful token mint"
    assert seen["admin_id"] == ADMIN_ID
    assert seen["action"] == ACTION
    assert seen["target_type"] == "emergency_override"
    assert seen["target_id"] is None
    assert seen["details"] == {"reason": REASON, "expires_minutes": 30}
    assert seen["request"].client.host == "203.0.113.4"


def test_gate_denial_mints_nothing_and_emits_no_audit(monkeypatch):
    """The approval gate is unchanged; a denied mint writes no token/audit."""
    from fastapi import HTTPException

    def denied(action, target_context=None):
        raise HTTPException(status_code=403, detail="approval required")

    seen: list[object] = []
    monkeypatch.setattr(migrations_route, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        migrations_route, "require_admin_permission", lambda request, scope: ADMIN_ID
    )
    monkeypatch.setattr(migrations_route, "require_approved_request", denied)
    monkeypatch.setattr(
        migrations_route, "log_admin_mutation", lambda *a, **k: seen.append(a)
    )

    manager = _Manager()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            migrations_route.generate_emergency_override(_Request(), _Body(), manager)
        )
    assert exc.value.status_code == 403
    assert manager.tracker.calls == []
    assert seen == []


def test_action_forces_db_audit_and_invalidates_caches():
    """Under file-only config the privileged action still forces a DB row."""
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
        assert perm_core.log_admin_action(None, ADMIN_ID, ACTION, "emergency_override")
        _, kwargs = get_logger.return_value.log_action.call_args
        assert kwargs["log_to_db"] is True
        assert invalidate.called
