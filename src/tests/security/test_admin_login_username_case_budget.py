"""Admin login case variants must spend the per-account password budget.

Admin accounts are provisioned through ``auth.register``, which enforces one
account per ``LOWER(username)`` (unique index plus pre-check). Every case
spelling of an admin username therefore names the same principal. The admin
password login, however, resolved the account with a case-sensitive
``username = ?`` predicate. A caller could rotate the case of a known admin
name so every guess took the "unknown user" branch: that branch only pays the
per-IP limiter and never reaches the per-account budget, which was added
specifically to bound distributed guessing against the single admin account.
With a source pool larger than the per-IP cap the admin password could be
guessed forever without ever charging its account-scoped budget.

The lookup must use the same case-insensitive rule provisioning enforces so
every case spelling resolves to the one admin and spends that account's
failure budget. The fake DB below emulates SQL's case-sensitive ``=`` for the
old predicate and ``LOWER() = LOWER()`` for the corrected one, so the test
exercises the actual SQL emitted by ``authenticate_admin``.
"""

from __future__ import annotations

import pytest

import src.core.admin.auth.auth_mixin as mixin
import src.core.database as database
import src.utils.encryption as encryption
from src.core.admin.auth.auth_mixin import AuthenticationMixin

_ARGON2 = "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA"


class _CaseSensitiveDB:
    """Minimal DB double that applies the username predicate in the SQL."""

    def __init__(self, stored_username: str):
        self.stored_username = stored_username
        self.row = {
            "id": 42,
            "password_hash": _ARGON2,
            "totp_enabled": 0,
            "must_setup_otp": 0,
        }
        self.lookups: list[str] = []

    def fetch_one(self, sql, params=()):
        if "FROM admin_users" not in sql:
            return None
        self.lookups.append(sql)
        name = str(params[0]) if params else ""
        if "LOWER(username) = LOWER(?)" in sql:
            matched = self.stored_username.lower() == name.lower()
        else:
            matched = self.stored_username == name
        return self.row if matched else None

    def execute(self, sql, params=()):
        return None


class _Manager(AuthenticationMixin):
    def __init__(self, db):
        self._db = db


def _prepare(monkeypatch):
    monkeypatch.setattr(
        mixin.config,
        "get",
        lambda key, default=None: (
            {
                "require_otp": False,
                "rate_limit": {
                    "max_attempts": 5,
                    "window_seconds": 300,
                    "lockout_seconds": 900,
                },
            }
            if key == "admin_ui"
            else default
        ),
    )
    monkeypatch.setattr(encryption, "verify_password", lambda password, h: False)
    monkeypatch.setattr(database, "reset_rate_limit", lambda *a, **k: None)


@pytest.mark.security
@pytest.mark.unit
def test_case_variants_share_the_admin_account_password_budget(monkeypatch):
    """Case spellings of one admin name must all charge the same budget."""
    _prepare(monkeypatch)
    buckets: dict[str, int] = {}

    def fake_check_rate_limit(key, limit, window_seconds):
        count = buckets.get(key, 0) + 1
        buckets[key] = count
        return count <= limit, max(0, limit - count)

    monkeypatch.setattr(database, "check_rate_limit", fake_check_rate_limit)

    db = _CaseSensitiveDB("admin")
    manager = _Manager(db)
    # None of these spellings is the exact-case stored name. Before the fix
    # every one took the "unknown user" branch; after the fix all resolve to
    # the one admin account and consume its per-account budget.
    variants = ["ADMIN", "Admin", "aDmIn", "AdMiN", "ADmin", "adMIN", "ADMIN", "Admin"]
    results = [
        manager.authenticate_admin(variant, "wrong-password", f"198.51.100.{i + 1}")
        for i, variant in enumerate(variants)
    ]

    assert any(r.rate_limited for r in results), (
        "admin password guessing evaded the per-account budget by rotating "
        "the case of the username"
    )
    assert all(r.token is None for r in results)
    assert any("admin_login_account:42" in key for key in buckets), (
        "the per-account budget was never charged"
    )
    assert any("LOWER(username) = LOWER(?)" in sql for sql in db.lookups), (
        "admin login lookup does not use the case-insensitive registration rule"
    )
