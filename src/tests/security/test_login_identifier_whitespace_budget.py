"""Whitespace-padded username spellings must not escape the login throttles.

Registration rejects whitespace in usernames (``validate_username`` uses a
fullmatch of ``^[a-zA-Z0-9_]+$``), so ``" admin "`` and ``"admin"`` name the
same principal.  ``blind_index`` already canonicalizes e-mail addresses with
``.lower().strip()``; the username lookup must do the same.  Otherwise a caller
can pad a known username to take the "unknown user" branch on every guess:
that branch never reaches the account-scoped password budget, so a source pool
larger than the per-IP cap can rotate paddings and keep guessing forever.

These tests are non-vacuous: with the raw ``(username,)`` parameter the padded
variants do not resolve and no account budget is charged; with the stripped
principal every variant resolves and charges it.
"""

from __future__ import annotations

import uuid
from unittest.mock import patch

import pytest

import src.core.admin.auth.auth_mixin as mixin
import src.core.database as database
import src.utils.encryption as encryption
from src.core.admin.auth.auth_mixin import AuthenticationMixin
from src.core.auth.exceptions import InvalidCredentialsError
from src.core.auth.passwords import validate_username

pytestmark = pytest.mark.security

_ARGON2 = "$argon2id$v=19$m=65536,t=3,p=2$c2FsdA$aGFzaA"


class _CaseSensitiveDB:
    """DB double that applies SQL's case-sensitive ``LOWER(a) = LOWER(?)``."""

    def __init__(self, stored_username: str):
        self.stored_username = stored_username
        self.row = {
            "id": 42,
            "password_hash": _ARGON2,
            "totp_enabled": 0,
            "must_setup_otp": 0,
        }
        self.lookups: list[str] = []
        self.params: list[str] = []

    def fetch_one(self, sql, params=()):
        if "FROM admin_users" not in sql:
            return None
        self.lookups.append(sql)
        name = str(params[0]) if params else ""
        self.params.append(name)
        matched = self.stored_username.lower() == name.lower()
        return self.row if matched else None

    def execute(self, sql, params=()):
        return None


class _Manager(AuthenticationMixin):
    def __init__(self, db):
        self._db = db


def _prepare_admin(monkeypatch):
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


def test_registration_never_allows_whitespace_in_a_username():
    """Non-vacuity: padding cannot be a distinct stored principal."""
    assert validate_username(" wsuser ")[0] is False
    assert validate_username("wsuser ")[0] is False
    assert validate_username("wsuser")[0] is True


def test_admin_login_whitespace_variants_share_the_account_budget(monkeypatch):
    """Padded spellings of one admin name must charge ONE account budget."""
    _prepare_admin(monkeypatch)
    buckets: dict[str, int] = {}

    def fake_check_rate_limit(key, limit, window_seconds):
        count = buckets.get(key, 0) + 1
        buckets[key] = count
        return count <= limit, max(0, limit - count)

    monkeypatch.setattr(database, "check_rate_limit", fake_check_rate_limit)

    db = _CaseSensitiveDB("admin")
    manager = _Manager(db)
    variants = [
        " admin ",
        "\tadmin",
        "admin ",
        "  ADMIN  ",
        " admin\t",
        "AdMiN ",
        "  admin  ",
        "admin  ",
    ]
    results = [
        manager.authenticate_admin(variant, "wrong-password", f"198.51.100.{i + 1}")
        for i, variant in enumerate(variants)
    ]

    assert any(r.rate_limited for r in results), (
        "admin password guessing evaded the per-account budget by padding the "
        "username with whitespace"
    )
    assert any("admin_login_account:42" in key for key in buckets), (
        "the per-account budget was never charged"
    )
    assert all("LOWER(username) = LOWER(?)" in sql for sql in db.lookups)
    # The lookup principal is canonicalized exactly like the blind-index rule.
    assert all(p == p.strip() for p in db.params), db.params


def _register_user(auth_manager):
    username = f"WsBudget_{uuid.uuid4().hex[:10]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        auth_manager.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    return username


def test_user_login_whitespace_variants_share_the_account_budget(
    db, auth_manager, monkeypatch
):
    """Padded spellings of one username must charge the user's failure counter."""
    manager = auth_manager._get_manager()
    monkeypatch.setitem(
        manager._config["security"], "credential_stuffing_ip_limit", 100
    )
    monkeypatch.setitem(manager._config["security"], "max_failed_attempts", 3)
    monkeypatch.setitem(manager._config["security"], "lockout_min_distinct_ips", 2)
    username = _register_user(auth_manager)

    variants = [
        f" {username} ",
        f"\t{username}",
        f"{username}  ",
        f"  {username.upper()}  ",
    ]
    ips = ["1.2.3.4", "5.6.7.8", "9.10.11.12", "13.14.15.16"]
    with patch.object(encryption, "verify_password", return_value=False):
        for variant, ip in zip(variants, ips):
            with pytest.raises(InvalidCredentialsError):
                auth_manager.login(variant, "WrongPassword123!", ip_address=ip)

    user = auth_manager.get_user_by_username(username)
    assert user.failed_login_attempts >= 3, (
        "padded username variants did not resolve to one account / one "
        "per-account failure bucket"
    )
    assert user.account_locked is True
