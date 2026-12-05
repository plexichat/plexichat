"""Admin OTP re-enrollment must inherit the account-scoped password budget.

``/admin/auth/2fa/begin-setup`` re-verifies the current password, and admin
sessions bypass the shared per-route rate limiter by default. Without the
account password budget a caller holding a stolen session could guess the
password without bound (and churn TOTP secrets) through the setup endpoint.
The budget is shared with login so switching endpoints cannot double guesses,
and its ``admin_login_account:`` namespace fails closed on limiter faults.

Non-vacuity: the tests observe the real ``_check_admin_password_budget`` path
and assert the guess after the budget is denied *before* any password
verification or secret generation happens.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest

from src.core.admin.auth import otp_setup_mixin as osm
from src.core.admin.auth.helpers import ADMIN_PASSWORD_MAX_ATTEMPTS


class _FakeLimits:
    """Deterministic sliding-window counter backed by a plain dict."""

    def __init__(self) -> None:
        self.counters: dict[str, list[float]] = {}
        self.now = 1000.0

    def check(self, key: str, limit: int, window: int) -> tuple[bool, int]:
        fresh = [ts for ts in self.counters.get(key, []) if ts > self.now - window]
        if len(fresh) >= limit:
            self.counters[key] = fresh
            return False, 0
        fresh.append(self.now)
        self.counters[key] = fresh
        return True, limit - len(fresh)


@pytest.fixture
def fake_limits(monkeypatch: pytest.MonkeyPatch) -> _FakeLimits:
    limits = _FakeLimits()
    monkeypatch.setattr("src.core.database.check_rate_limit", limits.check)
    # Timing ballast is exercised elsewhere; keep this test fast and observable.
    monkeypatch.setattr(
        "src.core.admin.auth.auth_mixin._burn_dummy_admin_password_verify",
        lambda _password: None,
    )
    return limits


def _mixin() -> osm.OTPSetupMixin:
    mixin = object.__new__(osm.OTPSetupMixin)
    mixin._db = MagicMock()
    return mixin


def test_begin_otp_setup_spends_shared_password_budget(
    monkeypatch: pytest.MonkeyPatch, fake_limits: _FakeLimits
) -> None:
    verified: list[str] = []
    generated: list[str] = []

    def _wrong_password(db: Any, admin_id: int, current_password: str):
        verified.append(current_password)
        return False, None, "Incorrect current password"

    monkeypatch.setattr(osm, "_verify_admin_password", _wrong_password)
    monkeypatch.setattr(osm.pyotp, "random_base32", lambda: generated.append("secret"))

    mixin = _mixin()
    for attempt in range(ADMIN_PASSWORD_MAX_ATTEMPTS):
        result = osm.OTPSetupMixin.begin_otp_setup(mixin, 42, f"guess-{attempt}")
        assert result.success is False
        assert result.error == "Incorrect current password"

    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS
    assert any("admin_login_account:42" in key for key in fake_limits.counters)

    denied = osm.OTPSetupMixin.begin_otp_setup(mixin, 42, "guess-after-budget")
    assert denied.success is False
    assert denied.rate_limited is True
    # Uniform with a wrong password: no throttling oracle at the HTTP boundary.
    assert denied.error == "Incorrect current password"
    # The denied guess never reaches Argon2 or the secret generator.
    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS
    assert generated == []


def test_begin_otp_setup_denies_when_password_limiter_faults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(key: str, limit: int, window: int) -> tuple[bool, int]:
        raise RuntimeError("limiter store down")

    monkeypatch.setattr("src.core.database.check_rate_limit", _boom)
    monkeypatch.setattr(
        "src.core.admin.auth.auth_mixin._burn_dummy_admin_password_verify",
        lambda _password: None,
    )
    called: list[str] = []
    monkeypatch.setattr(
        osm,
        "_verify_admin_password",
        lambda *args: called.append("verified") or (False, None, "unused"),
    )

    result = osm.OTPSetupMixin.begin_otp_setup(_mixin(), 42, "any-password")
    assert result.success is False
    assert result.rate_limited is True
    assert result.error == "Incorrect current password"
    assert called == [], "a faulted limiter must deny before any password check"
