"""Admin backup-code regeneration must spend the shared password budget.

``regenerate_backup_codes`` re-verifies the current password from an already
authenticated admin session, bypassing the shared per-route limiter. Every
guess must spend the account-scoped, fail-closed ``admin_login_account:``
budget before any Argon2 work or secret generation, or a caller holding a
stolen session could multiply the admin's online password guesses here.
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


def test_regenerate_backup_codes_spends_shared_password_budget(
    monkeypatch: pytest.MonkeyPatch, fake_limits: _FakeLimits
) -> None:
    verified: list[str] = []
    generated: list[str] = []

    def _wrong_password(db, admin_id, password):
        verified.append(password)
        return False, None, "Incorrect current password"

    monkeypatch.setattr(osm, "_verify_admin_password", _wrong_password)
    monkeypatch.setattr(
        osm.secrets, "token_hex", lambda n: generated.append(n) or "abcd"
    )

    mixin = _mixin()
    for attempt in range(ADMIN_PASSWORD_MAX_ATTEMPTS):
        ok, codes, _msg = osm.OTPSetupMixin.regenerate_backup_codes(
            mixin, 42, f"guess-{attempt}"
        )
        assert ok is False
        assert codes == []

    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS
    assert any("admin_login_account:42" in k for k in fake_limits.counters)

    # The next guess is refused by the shared budget before Argon2 or code
    # generation, and the error is uniform with a wrong password.
    ok, codes, msg = osm.OTPSetupMixin.regenerate_backup_codes(
        mixin, 42, "guess-after-budget"
    )
    assert ok is False
    assert codes == []
    assert msg == "Incorrect current password"
    assert len(verified) == ADMIN_PASSWORD_MAX_ATTEMPTS
    assert generated == []


def test_regenerate_backup_codes_denies_when_limiter_faults(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _boom(key: str, limit: int, window: int) -> tuple[bool, int]:
        raise RuntimeError("limiter store down")

    monkeypatch.setattr("src.core.database.check_rate_limit", _boom)
    called: list[str] = []
    monkeypatch.setattr(
        osm,
        "_verify_admin_password",
        lambda *args: called.append("verified") or (True, {}, ""),
    )

    ok, codes, _msg = osm.OTPSetupMixin.regenerate_backup_codes(
        _mixin(), 42, "any-password"
    )
    assert ok is False
    assert codes == []
    assert called == []
