"""Admin login must not leak admin account state through HTTP error text/status.

The admin login core returns fine-grained ``AdminLoginResult.error`` strings:

* ``Invalid credentials`` for a missing admin (and for a bad password),
* ``Insecure password hash on file; contact operator`` when the username does
  exist but its stored credential is a legacy/non-Argon2 hash,
* ``Too many login attempts. Try again in N seconds.`` for the per-IP throttle,
* ``Too many login attempts. Try again later.`` for the account-scoped lockout.

The route used to echo all of them verbatim. An unauthenticated caller could
therefore enumerate admin usernames and learn their state from the response
text -- unlike the public user-login route, which already answers every
credential/account-state failure with one uniform ``Invalid credentials``
error. The core keeps the detailed strings for the audit log and regression
tests; only the public HTTP response is normalised at the trust boundary.

Non-vacuity: each test feeds two *different* core errors to the same route and
requires byte-identical HTTP responses. Before the fix the responses differ,
so a passing assertion can only come from the boundary mapping -- not from a
broken harness.
"""

from __future__ import annotations

import asyncio
import inspect

import pytest
from fastapi import HTTPException

from src.api.routes.admin import auth as admin_auth_route
from src.api.schemas.admin import AdminLoginRequest
from src.core.admin.auth.dataclasses import AdminLoginResult

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _login_error(
    monkeypatch: pytest.MonkeyPatch, result: AdminLoginResult
) -> HTTPException:
    """Drive the real admin login route with a stubbed core verdict."""
    import src.api as api
    import src.core.admin as admin_core

    monkeypatch.setattr(
        admin_auth_route, "check_host_restriction", lambda *a, **k: None
    )
    monkeypatch.setattr(admin_core, "login", lambda *a, **k: result)
    # No DB -> the audit block short-circuits; it is not what is under test.
    monkeypatch.setattr(api, "get_db", lambda: None)

    body = AdminLoginRequest(username="probe-admin", password="pw")
    with pytest.raises(HTTPException) as caught:
        asyncio.run(admin_auth_route.admin_login({}, body))
    return caught.value


def test_nonexistent_and_legacy_hash_admin_are_indistinguishable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A missing admin and a valid admin with a legacy hash answer identically."""
    missing = _login_error(
        monkeypatch, AdminLoginResult(success=False, error="Invalid credentials")
    )
    legacy_hash = _login_error(
        monkeypatch,
        AdminLoginResult(
            success=False,
            error="Insecure password hash on file; contact operator",
        ),
    )

    assert missing.status_code == legacy_hash.status_code == 401
    assert missing.detail == legacy_hash.detail
    # The internal reason must never reach the caller.
    assert "hash" not in str(legacy_hash.detail).lower()
    assert "operator" not in str(legacy_hash.detail).lower()


def test_bad_password_and_nonexistent_admin_are_indistinguishable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Both states already share a core string; pin the wire response too."""
    missing = _login_error(
        monkeypatch, AdminLoginResult(success=False, error="Invalid credentials")
    )
    bad_password = _login_error(
        monkeypatch, AdminLoginResult(success=False, error="Invalid credentials")
    )
    assert missing.status_code == bad_password.status_code == 401
    assert missing.detail == bad_password.detail


def test_per_ip_and_account_lockout_are_indistinguishable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The two throttle reasons must not be separable by text or status."""
    ip_lockout = _login_error(
        monkeypatch,
        AdminLoginResult(
            success=False,
            error="Too many login attempts. Try again in 60 seconds.",
            rate_limited=True,
        ),
    )
    account_lockout = _login_error(
        monkeypatch,
        AdminLoginResult(
            success=False,
            error="Too many login attempts. Try again later.",
            rate_limited=True,
        ),
    )

    assert ip_lockout.status_code == account_lockout.status_code == 429
    assert ip_lockout.detail == account_lockout.detail
    # No per-attempt wait hint (it varies with limiter state).
    assert "60" not in str(account_lockout.detail)


def test_admin_login_route_never_echoes_the_core_error_string() -> None:
    """Static pin: admin_login maps failures, not forwards ``result.error``."""
    source = inspect.getsource(admin_auth_route.admin_login)
    assert '"message": result.error' not in source, (
        "admin_login echoes the core's account-state-specific error verbatim"
    )
    # The detailed reason is retained for operators, just never public.
    assert "logger.warning" in source
    assert "_ADMIN_LOGIN_PUBLIC_ERROR" in source
    assert "_ADMIN_LOGIN_THROTTLE_ERROR" in source
