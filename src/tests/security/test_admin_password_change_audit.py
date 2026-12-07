"""Admin password rotation must reach the privileged audit trail.

Changing an admin password is a privileged credential mutation: it rewrites
the credential and evicts every admin session.  The route used to answer 200
(or the uniform 400) with no ``admin_audit_log`` row at all -- and neither
``AdminLogger.log_password_change`` nor the ``password_change`` identifier in
``PRIVILEGED_ACTIONS`` was ever wired up.  A stolen admin session could
therefore rotate the credential with nothing in the operator trail.

These are scalar/attribute assertions on the row handed to the sink, for both
the success and the refusal path.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.routes.admin import auth as admin_auth_route
from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS

pytestmark = [pytest.mark.security, pytest.mark.unit]

ADMIN_ID = 4242
CLIENT_IP = "198.51.100.23"
DB = object()


class _Request:
    client = SimpleNamespace(host=CLIENT_IP)


class _Body:
    current_password = "Old-Passw0rd!"
    new_password = "New-Passw0rd!"


def _sink():
    seen = []

    def _log(
        db,
        admin_id,
        action,
        target_type=None,
        target_id=None,
        details=None,
        ip_address=None,
        user_agent=None,
        status="success",
    ):
        seen.append(
            {
                "db": db,
                "admin_id": admin_id,
                "action": action,
                "target_type": target_type,
                "target_id": target_id,
                "details": details,
                "ip": ip_address,
                "user_agent": user_agent,
                "status": status,
            }
        )
        return True

    return seen, _log


def _install(monkeypatch, result, sink):
    monkeypatch.setattr(admin_auth_route, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(admin_auth_route, "get_admin_from_token", lambda r: ADMIN_ID)
    monkeypatch.setattr("src.utils.net.get_client_ip", lambda r: CLIENT_IP)
    monkeypatch.setattr("src.api.get_db", lambda: DB)
    monkeypatch.setattr("src.core.admin.change_password", lambda *a, **k: result)
    monkeypatch.setattr("src.core.admin.permissions.log_admin_action", sink)


def test_successful_password_change_writes_audit_row(monkeypatch):
    seen, sink = _sink()
    _install(monkeypatch, (True, "Password updated successfully"), sink)

    response = asyncio.run(
        admin_auth_route.admin_change_password(_Request(), _Body())
    )

    assert response.success is True
    assert len(seen) == 1
    row = seen[0]
    assert row["db"] is DB
    assert row["admin_id"] == ADMIN_ID
    assert row["action"] == "password_change"
    assert row["target_type"] == "admin_user"
    assert row["target_id"] == ADMIN_ID
    assert row["ip"] == CLIENT_IP
    assert row["status"] == "success"


def test_refused_password_change_is_audited_as_failed(monkeypatch):
    seen, sink = _sink()
    _install(monkeypatch, (False, "Current password is incorrect"), sink)

    with pytest.raises(HTTPException) as caught:
        asyncio.run(admin_auth_route.admin_change_password(_Request(), _Body()))

    assert caught.value.status_code == 400
    assert len(seen) == 1
    assert seen[0]["action"] == "password_change"
    assert seen[0]["status"] == "failed"


def test_audit_failure_does_not_mask_the_password_change(monkeypatch):
    def _raising_sink(*args, **kwargs):
        raise RuntimeError("audit sink is down")

    _install(monkeypatch, (True, "Password updated successfully"), _raising_sink)

    response = asyncio.run(
        admin_auth_route.admin_change_password(_Request(), _Body())
    )
    assert response.success is True


def test_password_change_is_forced_to_the_db_audit_table():
    assert "password_change" in PRIVILEGE_MUTATING_ACTIONS
