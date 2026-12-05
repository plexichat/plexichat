"""Admin self-service password change must spend the shared password budget.

``POST /admin/auth/change-password`` re-verifies the current password from an
already authenticated admin session, so it bypasses the per-IP admin-login
limiter. Every guess must spend the account-scoped, fail-closed
``admin_login_account:`` budget before any Argon2 work, or a caller holding a
stolen session could multiply the admin's online password guesses here.
"""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from src.core.admin.auth import password_mixin as pm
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


def _mixin() -> pm.PasswordMixin:
    mixin = object.__new__(pm.PasswordMixin)
    mixin._db = MagicMock()
    return mixin


@pytest.mark.security
def test_change_password_spends_shared_password_budget(
    monkeypatch: pytest.MonkeyPatch, fake_limits: _FakeLimits
) -> None:
    verified: list[str] = []

    def _wrong_password(db, admin_id, password):
        verified.append(password)
        return False, None, "Incorrect current password"

    monkeypatch.setattr(pm, "_verify_admin_password", _wrong_password)

    mixin = _mixin()
    for attempt in range(ADMIN_PASSWORD_MAX_ATTEMPTS):
        ok, msg = pm.PasswordMixin.change_password(
            mixin, 42, f"guess-{attempt}", "NewValid123!"
        )
        assert ok is False
        assert msg == "Incorrect current password"

    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS
    assert any("admin_login_account:42" in k for k in fake_limits.counters)

    # The next guess is refused by the shared budget before any Argon2 work,
    # and the error is uniform with a wrong password so the budget stays hidden.
    ok, msg = pm.PasswordMixin.change_password(
        mixin, 42, "guess-after-budget", "NewValid123!"
    )
    assert ok is False
    assert msg == "Incorrect current password"
    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS


@pytest.mark.security
def test_change_password_denies_when_limiter_faults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(key: str, limit: int, window: int) -> tuple[bool, int]:
        raise RuntimeError("limiter store down")

    monkeypatch.setattr("src.core.database.check_rate_limit", _boom)
    called: list[str] = []
    monkeypatch.setattr(
        pm,
        "_verify_admin_password",
        lambda *args: called.append("verified") or (True, {"username": "admin"}, ""),
    )

    ok, _msg = pm.PasswordMixin.change_password(
        _mixin(), 42, "any-password", "NewValid123!"
    )
    assert ok is False
    assert called == []
