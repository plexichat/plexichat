"""Sibling OTP endpoints must charge the shared admin password guess budget.

``disable_otp`` and ``regenerate_backup_codes`` re-verify the current password
from an already authenticated admin session, which bypasses the shared
per-route limiter. Like ``begin_otp_setup``, each guess must spend the
account-scoped, fail-closed ``admin_login_account:`` budget before any Argon2
work, and a faulted store must deny before the real password check. Denials
are uniform with a wrong password so the budget state is not observable.
"""

from __future__ import annotations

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
    # Timing ballast is exercised in test_admin_login_dummy_verify_timing.
    monkeypatch.setattr(
        "src.core.admin.auth.auth_mixin._burn_dummy_admin_password_verify",
        lambda _password: None,
    )
    return limits


def _mixin() -> osm.OTPSetupMixin:
    mixin = object.__new__(osm.OTPSetupMixin)
    mixin._db = MagicMock()
    return mixin


def _wrong_password(db, admin_id, current_password):
    return False, None, "Incorrect current password"


def test_disable_otp_spends_shared_password_budget(
    monkeypatch: pytest.MonkeyPatch, fake_limits: _FakeLimits
) -> None:
    verified: list[str] = []
    monkeypatch.setattr(
        osm,
        "_verify_admin_password",
        lambda db, admin_id, password: (
            verified.append(password) or _wrong_password(db, admin_id, password)
        ),
    )
    mixin = _mixin()
    for attempt in range(ADMIN_PASSWORD_MAX_ATTEMPTS):
        ok, message = osm.OTPSetupMixin.disable_otp(
            mixin, 42, f"guess-{attempt}", "123456"
        )
        assert ok is False
        assert message == "Incorrect current password"

    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS
    assert any("admin_login_account:42" in key for key in fake_limits.counters)

    denied_ok, denied_message = osm.OTPSetupMixin.disable_otp(
        mixin, 42, "guess-after-budget", "123456"
    )
    assert denied_ok is False
    assert denied_message == "Incorrect current password"
    # The denied guess never reached Argon2 or the OTP factor check.
    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS


def test_regenerate_backup_codes_spends_shared_password_budget(
    monkeypatch: pytest.MonkeyPatch, fake_limits: _FakeLimits
) -> None:
    verified: list[str] = []
    monkeypatch.setattr(
        osm,
        "_verify_admin_password",
        lambda db, admin_id, password: (
            verified.append(password) or _wrong_password(db, admin_id, password)
        ),
    )
    mixin = _mixin()
    for attempt in range(ADMIN_PASSWORD_MAX_ATTEMPTS):
        ok, codes, message = osm.OTPSetupMixin.regenerate_backup_codes(
            mixin, 42, f"guess-{attempt}"
        )
        assert ok is False and codes == []
        assert message == "Incorrect current password"

    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS
    assert any("admin_login_account:42" in key for key in fake_limits.counters)

    denied_ok, denied_codes, denied_message = (
        osm.OTPSetupMixin.regenerate_backup_codes(mixin, 42, "guess-after-budget")
    )
    assert denied_ok is False and denied_codes == []
    assert denied_message == "Incorrect current password"
    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS


@pytest.mark.parametrize(
    "method,extra_args",
    [("disable_otp", ("123456",)), ("regenerate_backup_codes", ())],
)
def test_sibling_denies_when_password_limiter_faults(
    monkeypatch: pytest.MonkeyPatch, method: str, extra_args: tuple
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

    result = getattr(osm.OTPSetupMixin, method)(
        _mixin(), 42, "any-password", *extra_args
    )
    assert result[0] is False
    assert result[-1] == "Incorrect current password"
    assert called == [], "a faulted limiter must deny before any password check"
