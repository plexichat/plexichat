"""A rejected admin OTP challenge must leave a failed forced-DB audit row.

``verify_otp`` used to answer every refused challenge (bad code, invalid or
expired/replayed challenge token, exhausted budget) with a uniform 401/429 and
only a log line. Unlike admin password login -- which already writes a failed
row through the forced sink -- the OTP step left no operator-trail record for
second-factor brute force. The refusals now emit a failed privileged action
with a single fixed reason: no submitted code, challenge token, email or IP.

Run with::

    pytest -n 0 -q src/tests/security/test_admin_otp_challenge_failed_audit.py
"""

import asyncio
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.routes.admin import auth as auth_routes
from src.core.admin.auth.dataclasses import AdminLoginResult
from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS

pytestmark = pytest.mark.unit

SECRET_CODE = "123456"
SECRET_TOKEN = "challenge-token-SENTINEL"
CLIENT_IP = "203.0.113.9"


def _request():
    # get_client_ip() treats a non-Request object as a raw ASGI scope dict.
    return {"client": (CLIENT_IP, 1234), "headers": []}


class _OTPData:
    admin_id = 7
    code = SECRET_CODE
    challenge_token = SECRET_TOKEN
    is_setup = False


def _failed_result(error="Invalid OTP code"):
    return AdminLoginResult(success=False, error=error)


def _call():
    return asyncio.run(auth_routes.verify_otp(_request(), _OTPData()))


def test_rejected_admin_otp_challenge_reaches_forced_audit_sink():
    seen = []

    def _fake_sink(
        db,
        admin_id,
        action,
        target_type,
        target_id,
        details,
        ip_address=None,
        user_agent=None,
        status="success",
    ):
        seen.append(
            (admin_id, action, status, target_type, target_id, details, ip_address)
        )

    with (
        patch.object(auth_routes, "check_host_restriction", lambda r: None),
        patch(
            "src.core.admin.verify_otp", side_effect=lambda *a, **k: _failed_result()
        ),
        patch.object(auth_routes.api, "get_db", return_value=object()),
        patch("src.core.admin.permissions.log_admin_action", _fake_sink),
    ):
        with pytest.raises(HTTPException) as exc:
            _call()

    assert exc.value.status_code == 401
    assert len(seen) == 1, "a rejected OTP challenge must emit exactly one failed row"
    admin_id, action, status, target_type, target_id, details, ip_address = seen[0]
    assert (admin_id, action, status, target_type, target_id) == (
        7,
        "otp_verify",
        "failed",
        "admin_user",
        7,
    )
    assert details == {"reason": "otp_challenge_rejected"}
    assert ip_address is None
    serialised = repr(seen)
    assert SECRET_CODE not in serialised
    assert SECRET_TOKEN not in serialised
    assert CLIENT_IP not in serialised


def test_throttled_admin_otp_challenge_is_audited_with_fixed_reason():
    seen = []

    def _fake_sink(
        db,
        admin_id,
        action,
        target_type,
        target_id,
        details,
        ip_address=None,
        user_agent=None,
        status="success",
    ):
        seen.append((action, status, details, ip_address))

    with (
        patch.object(auth_routes, "check_host_restriction", lambda r: None),
        patch(
            "src.core.admin.verify_otp",
            side_effect=lambda *a, **k: _failed_result("Too many OTP attempts"),
        ),
        patch.object(auth_routes.api, "get_db", return_value=object()),
        patch("src.core.admin.permissions.log_admin_action", _fake_sink),
    ):
        with pytest.raises(HTTPException) as exc:
            _call()

    assert exc.value.status_code == 429
    assert seen == [
        ("otp_verify", "failed", {"reason": "otp_challenge_rejected"}, None)
    ]


def test_otp_verify_is_forced_db_action():
    assert "otp_verify" in PRIVILEGE_MUTATING_ACTIONS


def test_rejected_otp_forces_db_row_when_db_audit_disabled():
    calls = []

    class _Logger:
        def log_action(self, db, entry, log_to_file=True, log_to_db=True):
            calls.append((entry.action, entry.status, log_to_db))
            return True

    cfg = {"admin_ui": {"audit": {"log_to_file": False, "log_to_database": False}}}

    with (
        patch.object(auth_routes, "check_host_restriction", lambda r: None),
        patch(
            "src.core.admin.verify_otp", side_effect=lambda *a, **k: _failed_result()
        ),
        patch.object(auth_routes.api, "get_db", return_value=object()),
        patch("utils.config.get", lambda key, default=None: cfg.get(key, default)),
        patch("src.core.admin.logging.get_admin_logger", return_value=_Logger()),
    ):
        with pytest.raises(HTTPException):
            _call()

    assert calls == [("otp_verify", "failed", True)]
