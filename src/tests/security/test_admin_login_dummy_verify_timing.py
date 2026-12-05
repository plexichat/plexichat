"""Admin login denial paths must spend one Argon2 verification.

``authenticate_admin`` verifies a real Argon2 hash for a known admin with a
wrong password, but the unknown-user and account-budget-denial paths returned
immediately with no hashing work at all. That makes both denial reasons
measurably faster than a wrong guess, giving an unauthenticated caller a timing
oracle for admin usernames (and for whether an account's budget is exhausted).

Non-vacuity: each test records calls to ``encryption.verify_password``. On the
unfixed code the list is empty; the assertions require exactly one call with
the presented password and a dummy Argon2 hash.
"""

from __future__ import annotations

import pytest

import src.core.admin.auth.auth_mixin as mixin
import src.core.database as database
import src.utils.encryption as encryption
from src.core.admin.auth.auth_mixin import AuthenticationMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]

_ARGON2 = "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA"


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


def _known_admin_row():
    return {
        "id": 42,
        "password_hash": _ARGON2,
        "totp_enabled": 0,
        "must_setup_otp": 0,
    }


def _prepare(monkeypatch, verify_recorder, budget_allowed=True):
    monkeypatch.setattr(
        mixin.config,
        "get",
        lambda key, default=None: (
            {
                "require_otp": False,
                "rate_limit": {
                    "max_attempts": 100,
                    "window_seconds": 300,
                    "lockout_seconds": 900,
                },
            }
            if key == "admin_ui"
            else default
        ),
    )
    monkeypatch.setattr(mixin, "_check_rate_limit", lambda *a, **k: (True, 0))
    monkeypatch.setattr(
        mixin, "_check_admin_password_budget", lambda admin_id: budget_allowed
    )
    monkeypatch.setattr(encryption, "verify_password", verify_recorder)
    monkeypatch.setattr(database, "reset_rate_limit", lambda *a, **k: None)


def test_unknown_admin_performs_dummy_argon2_verify(monkeypatch) -> None:
    calls = []

    def recorder(password, hash_str):
        calls.append((password, hash_str))
        return False

    _prepare(monkeypatch, recorder)

    result = _manager(None).authenticate_admin(
        "definitely-not-an-admin", "guessed-password", "203.0.113.1"
    )

    assert result.success is False
    assert result.error == "Invalid credentials"
    assert len(calls) == 1, "unknown-user path skipped the Argon2 ballast"
    assert calls[0][0] == "guessed-password"
    assert "argon2" in calls[0][1], "ballast must be a real Argon2 hash"


def test_budget_denied_admin_performs_dummy_argon2_verify(monkeypatch) -> None:
    calls = []

    def recorder(password, hash_str):
        calls.append((password, hash_str))
        return False

    _prepare(monkeypatch, recorder, budget_allowed=False)

    result = _manager(_known_admin_row()).authenticate_admin(
        "admin", "guessed-password", "203.0.113.2"
    )

    assert result.success is False
    assert result.rate_limited is True
    assert len(calls) == 1, "budget-denial path skipped the Argon2 ballast"
    assert calls[0][0] == "guessed-password"
    assert "argon2" in calls[0][1]


def test_known_admin_wrong_password_still_verifies_once(monkeypatch) -> None:
    """Parity check: the real path remains exactly one Argon2 verification."""
    calls = []

    def recorder(password, hash_str):
        calls.append((password, hash_str))
        return False

    _prepare(monkeypatch, recorder)

    result = _manager(_known_admin_row()).authenticate_admin(
        "admin", "guessed-password", "203.0.113.3"
    )

    assert result.success is False
    assert result.error == "Invalid credentials"
    assert len(calls) == 1
    assert calls[0][1] == _ARGON2
