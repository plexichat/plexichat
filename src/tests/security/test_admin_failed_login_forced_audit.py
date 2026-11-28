"""Rejected admin logins must leave a forced database audit row.

The admin login route used to gate its audit write on ``result.user_id``.
Every failure branch of the core login returns an ``AdminLoginResult`` with
that field at its ``None`` default, so failed/throttled attempts produced no
audit row at all -- exactly the signal needed to spot credential stuffing.
The write also bypassed the shared privileged sink, so a file-only audit
configuration could silently discard it.
"""

import asyncio
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.routes.admin import auth as auth_routes
from src.core.admin.auth.dataclasses import AdminLoginResult

pytestmark = pytest.mark.unit


def _request():
    # get_client_ip() treats a non-Request object as a raw ASGI scope dict.
    return {"client": ("203.0.113.9", 1234), "headers": []}


class _LoginData:
    username = "admin"
    password = "wrong-password"


def _failed_result():
    # Mirrors every core failure branch: no user_id is supplied.
    return AdminLoginResult(success=False, error="Invalid credentials")


def _call_login():
    return asyncio.run(auth_routes.admin_login(_request(), _LoginData()))


def test_failed_login_reaches_forced_audit_sink():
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
        seen.append((admin_id, action, status, target_type, target_id))

    with (
        patch.object(auth_routes, "check_host_restriction", lambda r: None),
        patch("src.core.admin.login", side_effect=lambda u, p, ip: _failed_result()),
        patch.object(auth_routes.api, "get_db", return_value=object()),
        patch("src.core.admin.permissions.log_admin_action", _fake_sink),
    ):
        with pytest.raises(HTTPException) as exc:
            _call_login()

    assert exc.value.status_code == 401
    assert seen == [(0, "login", "failed", "admin_user", None)]


def test_failed_login_forces_db_row_when_db_audit_disabled():
    calls = []

    class _Logger:
        def log_action(self, db, entry, log_to_file=True, log_to_db=True):
            calls.append((entry.action, entry.status, log_to_db))
            return True

    cfg = {"admin_ui": {"audit": {"log_to_file": False, "log_to_database": False}}}

    with (
        patch.object(auth_routes, "check_host_restriction", lambda r: None),
        patch("src.core.admin.login", side_effect=lambda u, p, ip: _failed_result()),
        patch.object(auth_routes.api, "get_db", return_value=object()),
        patch("utils.config.get", lambda key, default=None: cfg.get(key, default)),
        patch("src.core.admin.logging.get_admin_logger", return_value=_Logger()),
    ):
        with pytest.raises(HTTPException):
            _call_login()

    assert calls == [("login", "failed", True)]
