"""A duplicated backup code must not be redeemable twice.

Backup codes are single-use: consumption removes the matched digest from
``backup_codes_hash`` under a compare-and-set. Generation used to draw each
code independently, so a repeated draw produced two identical digests and
burning the matched slot left the duplicate copy live -- the same recovery
code could mint a second session on a fresh challenge. Minting now
deduplicates, and every consumption path burns all copies of the matched
digest so accounts already holding a duplicated digest are covered too.
"""

import json
from unittest.mock import patch

import pyotp
import pytest

from src.core.auth import totp as totp_module
from src.core.auth.exceptions import TwoFactorInvalidError
from src.core.auth.managers.twofactor import clear_twofa_attempts
from src.core.auth.models import AuthStatus
from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]


def test_generate_backup_codes_never_mints_duplicates(monkeypatch):
    draws = iter(
        [
            b"\xaa" * 4,
            b"\xaa" * 4,  # duplicate draw: must be skipped, not issued twice
            b"\xbb" * 4,
            b"\xaa" * 4,  # duplicate again
            b"\xcc" * 4,
        ]
    )
    monkeypatch.setattr(totp_module.os, "urandom", lambda n: next(draws))

    codes = totp_module.generate_backup_codes(count=3)

    assert codes == ["AAAA-AAAA", "BBBB-BBBB", "CCCC-CCCC"]
    assert len(set(codes)) == 3


def test_generate_backup_codes_fails_closed_on_broken_rng(monkeypatch):
    monkeypatch.setattr(totp_module.os, "urandom", lambda n: b"\xaa" * n)

    with pytest.raises(ValueError):
        totp_module.generate_backup_codes(count=3)


def _make_user(auth_manager, username):
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username, f"{username}@example.com", "TestPass123!"
        )
    setup = auth_manager.setup_2fa(user.id)
    totp = pyotp.TOTP(setup.secret)
    assert auth_manager.confirm_2fa(user.id, totp.now()) is True
    return user


def _challenge(auth_manager, username):
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(username, "TestPass123!")
    assert result.status is AuthStatus.TWO_FACTOR_REQUIRED
    return result.challenge_token


def test_complete_2fa_burns_every_copy_of_a_duplicated_backup_code(
    auth_manager, db
):
    username = "sec_dup_backup_replay"
    user = _make_user(auth_manager, username)
    mgr = auth_manager._get_manager()

    # Seed the pre-fix state: the same digest stored twice, as an
    # independent-draw collision (or a legacy writer) would have left it.
    duplicated = "ABCD-EFGH"
    other = "0123-4567"
    hashes = totp_module.hash_backup_codes([duplicated, duplicated, other])
    mgr._db.execute(
        "UPDATE auth_users SET backup_codes_hash = ? WHERE id = ?",
        (json.dumps(hashes), user.id),
    )

    clear_twofa_attempts()
    first = auth_manager.complete_2fa(_challenge(auth_manager, username), duplicated)
    assert first.status is AuthStatus.SUCCESS

    # Both copies are gone; only the unrelated code remains.
    row = mgr._db.fetch_one(
        "SELECT backup_codes_hash FROM auth_users WHERE id = ?", (user.id,)
    )
    assert json.loads(row["backup_codes_hash"]) == totp_module.hash_backup_codes(
        [other]
    )

    # And the burned code cannot be redeemed a second time.
    clear_twofa_attempts()
    with pytest.raises(TwoFactorInvalidError):
        auth_manager.complete_2fa(_challenge(auth_manager, username), duplicated)
