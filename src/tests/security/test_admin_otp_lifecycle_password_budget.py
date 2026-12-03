"""OTP setup/disable password re-checks must spend the shared password budget.

``begin_otp_setup`` and ``disable_otp`` re-verify the current password from an
already authenticated admin session, bypassing the per-IP admin-login limiter.
Every guess must spend the account-scoped, fail-closed ``admin_login_account:``
counter before any Argon2 work, just like login / step-up reauth / password
change / backup-code regeneration. Otherwise a caller holding a stolen session
gets an unlimited online password oracle through the OTP lifecycle.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from src.core.admin.auth import otp_setup_mixin as osm
from src.core.admin.auth.helpers import ADMIN_PASSWORD_MAX_ATTEMPTS


class _FakeLimits:
    """Deterministic sliding-window counter keyed like the shared limiter."""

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
    return limits


def _mixin() -> osm.OTPSetupMixin:
    mixin = object.__new__(osm.OTPSetupMixin)
    mixin._db = MagicMock()
    return mixin


def _wrong_password(verified: list[str]):
    def _verify(db, admin_id, password):
        verified.append(password)
        return False, None, "Incorrect current password"

    return _verify


@pytest.mark.security
def test_begin_otp_setup_spends_shared_password_budget(
    monkeypatch: pytest.MonkeyPatch, fake_limits: _FakeLimits
) -> None:
    verified: list[str] = []
    monkeypatch.setattr(osm, "_verify_admin_password", _wrong_password(verified))
    mixin = _mixin()

    for attempt in range(ADMIN_PASSWORD_MAX_ATTEMPTS):
        result = osm.OTPSetupMixin.begin_otp_setup(mixin, 42, f"guess-{attempt}")
        assert result.success is False
        assert result.error == "Incorrect current password"

    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS
    assert any("admin_login_account:42" in k for k in fake_limits.counters)

    # Next guess is refused by the shared budget before any Argon2 work, with
    # an error uniform with a wrong password so the budget stays unobservable.
    result = osm.OTPSetupMixin.begin_otp_setup(mixin, 42, "guess-after-budget")
    assert result.success is False
    assert result.error == "Incorrect current password"
    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS


@pytest.mark.security
def test_disable_otp_spends_shared_password_budget(
    monkeypatch: pytest.MonkeyPatch, fake_limits: _FakeLimits
) -> None:
    verified: list[str] = []
    monkeypatch.setattr(osm, "_verify_admin_password", _wrong_password(verified))
    mixin = _mixin()

    for attempt in range(ADMIN_PASSWORD_MAX_ATTEMPTS):
        ok, msg = osm.OTPSetupMixin.disable_otp(mixin, 42, f"guess-{attempt}", "000000")
        assert ok is False
        assert msg == "Incorrect current password"

    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS
    ok, msg = osm.OTPSetupMixin.disable_otp(mixin, 42, "guess-after-budget", "000000")
    assert ok is False
    assert msg == "Incorrect current password"
    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS


@pytest.mark.security
def test_otp_lifecycle_denies_when_limiter_faults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(key: str, limit: int, window: int) -> tuple[bool, int]:
        raise RuntimeError("limiter store down")

    monkeypatch.setattr("src.core.database.check_rate_limit", _boom)
    verified: list[str] = []
    monkeypatch.setattr(osm, "_verify_admin_password", _wrong_password(verified))
    mixin = _mixin()

    result = osm.OTPSetupMixin.begin_otp_setup(mixin, 42, "any-password")
    assert result.success is False
    ok, _msg = osm.OTPSetupMixin.disable_otp(mixin, 42, "any-password", "000000")
    assert ok is False
    assert verified == []
