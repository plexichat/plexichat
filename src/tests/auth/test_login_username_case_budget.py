"""Regression: username case variants must not evade the per-account login budget.

``auth_users.username`` is unique case-insensitively: registration rejects a
second account whose ``LOWER(username)`` collides and the schema carries a
unique index on ``LOWER(username)``. The login lookup, however, matched the
stored username with a case-sensitive ``username = ?`` predicate. A caller
holding one real account could rotate the *case* of its username on every
guess: each variant missed the account, took the "unknown user" branch, and
only charged the global per-IP budget without ever recording a per-(account,
IP) failure or advancing the distributed account lockout. From a botnet (or
any source pool larger than the global budget) the account could be guessed
forever without triggering the per-account controls.

The lookup must use the same case-insensitive rule registration enforces so
every case spelling of one username resolves to the same account and spends
that account's failure budget.
"""

import uuid
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import InvalidCredentialsError
from src.utils import encryption

pytestmark = [pytest.mark.auth]


def _register_case_user(auth_manager):
    username = f"CaseBudget_{uuid.uuid4().hex[:10]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        auth_manager.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    return username


def test_username_case_variants_share_the_account_guess_budget(
    db, auth_manager, monkeypatch
):
    manager = auth_manager._get_manager()
    # Keep the global per-IP budget out of the way: this test targets the
    # per-account lockout, which requires failures from two distinct IPs.
    monkeypatch.setitem(
        manager._config["security"], "credential_stuffing_ip_limit", 100
    )
    monkeypatch.setitem(manager._config["security"], "max_failed_attempts", 3)
    monkeypatch.setitem(manager._config["security"], "lockout_min_distinct_ips", 2)
    username = _register_case_user(auth_manager)

    # None of these spellings is the exact-case stored username. Before the
    # fix every one took the "unknown user" branch; after the fix all four
    # resolve to the one case-insensitive account.
    variants = [
        username.lower(),
        username.upper(),
        username.swapcase(),
        username.lower(),
    ]
    ips = ["1.2.3.4", "5.6.7.8", "1.2.3.4", "5.6.7.8"]
    with patch.object(encryption, "verify_password", return_value=False):
        for variant, ip in zip(variants, ips):
            with pytest.raises(InvalidCredentialsError):
                auth_manager.login(variant, "WrongPassword123!", ip_address=ip)

    user = auth_manager.get_user_by_username(username)
    assert user.failed_login_attempts >= 3
    assert user.account_locked is True
