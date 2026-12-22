"""Admin credential and telemetry mutations must leave an audit row.

Disabling OTP, regenerating backup codes and resetting telemetry are
state-changing admin operations that wrote the state without a row in the
shared admin audit sink.  The tests below call the handlers directly and
assert the sink receives actor/action/target while the submitted password,
OTP code and freshly minted backup codes never leave the handler.
"""

import asyncio
import json
from types import SimpleNamespace

import pytest

import src.api.routes.admin.auth as auth_route
import src.api.routes.admin.telemetry as telemetry_route
import src.core.admin as admin_core
import src.core.telemetry as telemetry_core
from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS

ADMIN_ID = 77
CLIENT_IP = "203.0.113.9"
SECRET_PASSWORD = "SECRET-password-hunter2"
SECRET_OTP = "654321"
SECRET_BACKUP_CODES = ["SECRET-AAAA1111", "SECRET-BBBB2222"]


class _Client:
    host = CLIENT_IP


class _Request:
    client = _Client()


@pytest.fixture
def sink(monkeypatch):
    seen = []

    def fake_sink(request, admin_id, action, target_type, target_id=None, details=None):
        seen.append(
            {
                "request": request,
                "admin_id": admin_id,
                "action": action,
                "target_type": target_type,
                "target_id": target_id,
                "details": details,
            }
        )
        return True

    monkeypatch.setattr(auth_route, "log_admin_mutation", fake_sink)
    monkeypatch.setattr(telemetry_route, "log_admin_mutation", fake_sink)
    return seen


@pytest.fixture(autouse=True)
def _neutralise_gates(monkeypatch):
    monkeypatch.setattr(auth_route, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(auth_route, "get_admin_from_token", lambda request: ADMIN_ID)
    monkeypatch.setattr(telemetry_route, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        telemetry_route,
        "require_admin_permission",
        lambda request, perm: ADMIN_ID,
    )


def _blob(row):
    return json.dumps(
        {
            "action": row["action"],
            "target_type": row["target_type"],
            "target_id": row["target_id"],
            "details": row["details"],
        }
    )


def test_otp_disable_writes_audit_without_secrets(monkeypatch, sink):
    monkeypatch.setattr(
        admin_core, "disable_otp", lambda admin_id, password, code: (True, "ok")
    )

    result = asyncio.run(
        auth_route.admin_disable_otp(
            _Request(),
            SimpleNamespace(current_password=SECRET_PASSWORD, code=SECRET_OTP),
        )
    )

    assert result.success is True
    assert len(sink) == 1
    row = sink[0]
    assert row["admin_id"] == ADMIN_ID
    assert row["action"] == "admin_user.otp_disable"
    assert row["target_type"] == "admin_user"
    assert row["target_id"] == ADMIN_ID
    assert row["details"] is None
    blob = _blob(row)
    assert SECRET_PASSWORD not in blob
    assert SECRET_OTP not in blob


def test_backup_code_regeneration_writes_audit_without_codes(monkeypatch, sink):
    monkeypatch.setattr(
        admin_core,
        "regenerate_backup_codes",
        lambda admin_id, password: (True, list(SECRET_BACKUP_CODES), "ok"),
    )

    result = asyncio.run(
        auth_route.admin_regenerate_backup_codes(
            _Request(), SimpleNamespace(current_password=SECRET_PASSWORD)
        )
    )

    assert result.backup_codes == SECRET_BACKUP_CODES
    assert len(sink) == 1
    row = sink[0]
    assert row["admin_id"] == ADMIN_ID
    assert row["action"] == "admin_user.backup_codes.regenerate"
    assert row["target_type"] == "admin_user"
    assert row["target_id"] == ADMIN_ID
    assert row["details"] is None
    blob = _blob(row)
    assert SECRET_PASSWORD not in blob
    for code in SECRET_BACKUP_CODES:
        assert code not in blob


def test_credential_actions_are_forced_into_the_db_audit_table():
    assert "admin_user.otp_disable" in PRIVILEGE_MUTATING_ACTIONS
    assert "admin_user.backup_codes.regenerate" in PRIVILEGE_MUTATING_ACTIONS


def test_telemetry_reset_writes_audit(monkeypatch, sink):
    resets = []
    monkeypatch.setattr(telemetry_core, "is_setup", lambda: True)
    monkeypatch.setattr(
        telemetry_core, "reset_all_stats", lambda: resets.append(True) or 0
    )

    result = asyncio.run(telemetry_route.reset_telemetry_stats(_Request()))

    assert result.success is True
    assert resets == [True]
    assert len(sink) == 1
    row = sink[0]
    assert row["admin_id"] == ADMIN_ID
    assert row["action"] == "telemetry.reset"
    assert row["target_type"] == "telemetry"
    assert row["target_id"] is None
    assert row["details"] is None
