"""Regression: admin password login must not leak username existence via timing.

``authenticate_admin`` used to return immediately for an unknown admin username
while a known username with a wrong password ran a real Argon2 verification.
That gave an enumeration oracle: verifier work (and response time) depended on
whether the submitted username existed. The unknown-user path must pay the same
hasher cost and return the same error shape as a wrong password.
"""

from __future__ import annotations

import pytest

import src.core.admin.auth.auth_mixin as mixin
import src.core.database as database
import src.utils.encryption as encryption
from src.core.admin.auth.auth_mixin import AuthenticationMixin

_ARGON2 = "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA"
_ADMIN_CONFIG = {
    "require_otp": False,
    "rate_limit": {"max_attempts": 5, "window_seconds": 300, "lockout_seconds": 900},
}


class _FakeDB:
    def __init__(self, row):
        self.row = row

    def fetch_one(self, sql, params=()):
        return self.row if "FROM admin_users" in sql else None

    def execute(self, sql, params=()):
        return None


def _manager(row):
    class Manager(AuthenticationMixin):
        def __init__(self, db):
            self._db = db

    return Manager(_FakeDB(row))


def _prepare(monkeypatch, verify):
    # Both limiters stay open so the only difference under test is the
    # username-existence branch itself.
    monkeypatch.setattr(mixin, "_check_rate_limit", lambda *a, **k: (True, 0))
    monkeypatch.setattr(
        mixin.config,
        "get",
        lambda key, default=None: (_ADMIN_CONFIG if key == "admin_ui" else default),
    )
    monkeypatch.setattr(encryption, "verify_password", verify)
    monkeypatch.setattr(database, "reset_rate_limit", lambda *a, **k: None)
    monkeypatch.setattr(
        database, "check_rate_limit", lambda key, limit, window: (True, limit)
    )


@pytest.mark.security
@pytest.mark.unit
def test_unknown_admin_and_wrong_password_are_uniform(monkeypatch):
    calls = []

    def fake_verify(password, h):
        calls.append((password, h))
        return False

    _prepare(monkeypatch, fake_verify)
    ip = "198.51.100.7"

    unknown = _manager(None).authenticate_admin("no-such-admin", "hunter2", ip)
    after_unknown = list(calls)

    known_row = {
        "id": 42,
        "password_hash": _ARGON2,
        "totp_enabled": 0,
        "must_setup_otp": 0,
    }
    known = _manager(known_row).authenticate_admin("admin", "hunter2", ip)

    # Both paths must run the verifier exactly once. The old code skipped it
    # entirely for an unknown username, making that case measurably faster.
    assert len(after_unknown) == 1, "unknown admin skipped password verification"
    assert len(calls) == 2, "wrong-password path did not verify exactly once"
    assert after_unknown[0][0] == "hunter2"

    # Error shape must be identical between the two cases.
    assert unknown.error == known.error == "Invalid credentials"
    assert unknown.success is False and known.success is False
    assert unknown.rate_limited == known.rate_limited
    assert unknown.token is None and known.token is None
