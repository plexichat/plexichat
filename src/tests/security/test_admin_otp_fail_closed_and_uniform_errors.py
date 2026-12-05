"""Admin OTP guess budgets must fail closed and their API must not leak factor state.

Two independent properties are pinned here:

1. The account/challenge/disable OTP budgets share ``check_rate_limit``'s
   ``admin_otp:*`` / ``disable:*`` namespaces. Those are bearer-credential
   guards: a limiter backend fault must deny even when an operator enabled
   ``rate_limiting.fail_open_on_backend_error`` and the deployment-wide
   ``PLEXICHAT_REQUIRE_FAIL_CLOSED`` switch is unset. A wholly unavailable
   shared store must not split the budget across worker processes either.

2. The admin 2FA HTTP endpoints must not echo the core's fine-grained error
   strings. ``Code already used`` / ``Backup code already used`` tell an
   unauthenticated caller that a presented code or factor was previously
   accepted, unlike the user-facing 2FA route which answers every code failure
   uniformly. The core keeps detailed errors for logs and regression tests; the
   public response is normalised at the route boundary.

Non-vacuity: each limiter test first proves an ordinary probe key *does* fail
open / degrade under the same fault, so a passing assertion can only come from
the admin OTP namespace being fail-closed -- not from a broken fault harness.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from fastapi import HTTPException

from src.api.routes.admin import auth as admin_auth_route
from src.api.schemas.admin.admin_auth import AdminOTPDisableRequest, OTPVerifyRequest
from src.core.admin.auth import otp_mixin as otp_mixin_mod
from src.core.admin.auth.dataclasses import AdminLoginResult
from src.core.database.cache import rate_limit as rate_limit_mod

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _FaultyClient:
    """Valkey client that raises on every limiter operation."""

    def eval_lua(self, *_a: Any, **_k: Any) -> Any:
        raise rate_limit_mod.ValkeyOperationError("limiter store down")


def _config_get(monkeypatch: pytest.MonkeyPatch, *, fail_open: bool) -> None:
    import utils.config as config

    monkeypatch.setattr(
        config,
        "get",
        lambda section, default=None: (
            {"fail_open_on_backend_error": fail_open}
            if section == "rate_limiting"
            else default
        ),
    )


def _install_operation_fault(
    monkeypatch: pytest.MonkeyPatch, *, fail_open: bool = True
) -> None:
    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", raising=False)
    monkeypatch.setattr(rate_limit_mod, "get_client", lambda: _FaultyClient())
    monkeypatch.setattr(rate_limit_mod, "is_available", lambda: True)
    _config_get(monkeypatch, fail_open=fail_open)


def _install_unavailable_store(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", raising=False)
    monkeypatch.setattr(rate_limit_mod, "get_client", lambda: None)
    monkeypatch.setattr(rate_limit_mod, "is_available", lambda: False)
    _config_get(monkeypatch, fail_open=True)


_ADMIN_OTP_KEYS = (
    "admin_otp_account:42",  # account-wide login/setup/disable budget
    "admin_otp:" + "a" * 64,  # per-challenge login/setup budget (fingerprint)
    "admin_otp_disable:42",  # disable-flow budget
    "disable:42",  # legacy name of the disable-flow budget
)


@pytest.mark.parametrize("key", _ADMIN_OTP_KEYS)
def test_admin_otp_budget_denies_on_limiter_backend_error(
    monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    """A backend fault + fail-open config must not grant an OTP guess."""
    _install_operation_fault(monkeypatch, fail_open=True)
    # Harness proof: the global override really is active for ordinary keys.
    assert rate_limit_mod.check_rate_limit("probe:key", 5, 60)[0] is True
    assert rate_limit_mod.check_rate_limit(key, 5, 900) == (False, 0)


@pytest.mark.parametrize("key", _ADMIN_OTP_KEYS)
def test_admin_otp_budget_denies_when_shared_store_unavailable(
    monkeypatch: pytest.MonkeyPatch, key: str
) -> None:
    """No shared store must not split an OTP budget into per-process buckets."""
    _install_unavailable_store(monkeypatch)
    # Harness proof: ordinary keys still get the in-process fallback.
    assert rate_limit_mod.check_rate_limit("probe:key", 5, 60)[0] is True
    assert rate_limit_mod.check_rate_limit(key, 5, 900) == (False, 0)


def test_mixin_account_budget_is_not_unlimited_under_fault(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The admin OTP mixin's real account budget denies instead of guessing on."""
    _install_operation_fault(monkeypatch, fail_open=True)
    assert otp_mixin_mod._check_admin_otp_budget(42) is False


def test_hard_require_fail_closed_switch_is_honoured_for_admin_otp(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``PLEXICHAT_REQUIRE_FAIL_CLOSED`` must override fail-open for every key."""
    _install_operation_fault(monkeypatch, fail_open=True)
    monkeypatch.setenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", "1")
    assert rate_limit_mod.check_rate_limit("admin_otp_account:42", 5, 900) == (False, 0)
    # Non-vacuity: with the switch cleared the override is live for ordinary
    # keys, so the denial above is attributable to the switch.
    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED")
    assert rate_limit_mod.check_rate_limit("probe:key", 5, 60)[0] is True


# --- Public error responses ------------------------------------------------


def _otp_body() -> OTPVerifyRequest:
    return OTPVerifyRequest(admin_id=1, code="123456", challenge_token="c" * 24)


def _verify_error(monkeypatch: pytest.MonkeyPatch, error: str) -> HTTPException:
    monkeypatch.setattr(
        admin_auth_route, "check_host_restriction", lambda *a, **k: None
    )
    import src.core.admin as admin_core

    failed = AdminLoginResult(success=False, error=error)
    monkeypatch.setattr(admin_core, "verify_otp", lambda *a, **k: failed)
    monkeypatch.setattr(admin_core, "verify_otp_setup", lambda *a, **k: failed)
    with pytest.raises(HTTPException) as caught:
        asyncio.run(admin_auth_route.verify_otp(object(), _otp_body()))
    return caught.value


def test_otp_verify_response_does_not_distinguish_used_from_invalid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reused TOTP, reused backup code and invalid code answer identically."""
    reused_totp = _verify_error(monkeypatch, "Code already used — wait for next code")
    reused_backup = _verify_error(monkeypatch, "Backup code already used")
    invalid = _verify_error(monkeypatch, "Invalid OTP code")

    assert reused_totp.detail == reused_backup.detail == invalid.detail
    assert "already used" not in str(reused_totp.detail).lower()


def test_otp_disable_response_does_not_distinguish_used_from_invalid(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The 2FA-disable route must not echo the core's reuse message either."""
    monkeypatch.setattr(
        admin_auth_route, "check_host_restriction", lambda *a, **k: None
    )
    monkeypatch.setattr(admin_auth_route, "get_admin_from_token", lambda *a, **k: 1)
    import src.core.admin as admin_core

    def _fail(*args: Any, **kwargs: Any):
        return False, "Code already used — wait for next code"

    monkeypatch.setattr(admin_core, "disable_otp", _fail)
    with pytest.raises(HTTPException) as caught:
        asyncio.run(
            admin_auth_route.admin_disable_otp(
                object(), AdminOTPDisableRequest(current_password="pw", code="12345678")
            )
        )
    detail = caught.value.detail
    assert "already used" not in str(detail).lower()

    invalid = AdminLoginResult(success=False, error="Invalid OTP or backup code")
    monkeypatch.setattr(
        admin_core, "disable_otp", lambda *a, **k: (False, invalid.error)
    )
    with pytest.raises(HTTPException) as caught_invalid:
        asyncio.run(
            admin_auth_route.admin_disable_otp(
                object(), AdminOTPDisableRequest(current_password="pw", code="12345678")
            )
        )
    assert caught.value.detail == caught_invalid.value.detail
