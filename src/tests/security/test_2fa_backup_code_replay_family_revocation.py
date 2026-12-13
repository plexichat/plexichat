"""Regression: replay of a consumed 2FA backup code revokes its session family.

``complete_2fa`` verifies a backup code in constant time, but the losing
conditional ``backup_codes_hash`` consume only reported "Invalid code": the
session minted by the first redemption stayed live after an authenticated
replay. Mirror the accepted OAuth / 2FA-challenge / admin-OTP replay family
revocations: revoke every live session for the account when the verified
single-use code's conditional consume loses. A wrong secret fails verification
before the revocation branch and cannot be used as a user-wide logout.
"""

from types import SimpleNamespace
from unittest.mock import patch

import pyotp
import pytest

from src.core.auth import totp as totp_module
from src.core.auth.exceptions import TwoFactorInvalidError
from src.core.auth.managers.twofactor import clear_twofa_attempts
from src.core.auth.models import AuthStatus
from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]

CAS_SQL = (
    "SET backup_codes_hash = ? WHERE id = ? "
    "AND totp_secret_encrypted = ? AND backup_codes_hash = ?"
)


def _live_sessions(db, user_id):
    row = db.fetch_one(
        "SELECT COUNT(*) AS c FROM auth_sessions WHERE user_id = ? AND revoked = 0",
        (user_id,),
    )
    return row["c"]


def _make_user(auth_manager, username):
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username, f"{username}@example.com", "TestPass123!"
        )
    setup = auth_manager.setup_2fa(user.id)
    totp = pyotp.TOTP(setup.secret)
    assert auth_manager.confirm_2fa(user.id, totp.now()) is True
    return user, setup.backup_codes[0]


def _challenge(auth_manager, username):
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(username, "TestPass123!")
    assert result.status is AuthStatus.TWO_FACTOR_REQUIRED
    return result.challenge_token


def _rigged_cas(db):
    """Force the backup-code consume to report a losing (replayed) CAS."""
    real_execute = db.execute

    def execute(sql, params=None):
        if CAS_SQL in sql:
            return SimpleNamespace(rowcount=0)
        return real_execute(sql, params)

    return execute


def test_backup_code_replay_revokes_derived_session_family(auth_manager, db):
    user, code = _make_user(auth_manager, "sec225_backup_replay")

    clear_twofa_attempts()
    first = auth_manager.complete_2fa(
        _challenge(auth_manager, "sec225_backup_replay"), code
    )
    assert first.status is AuthStatus.SUCCESS
    assert _live_sessions(db, user.id) == 1

    # Fresh challenge, so the replayed credential is the backup code, not the
    # challenge. Simulate the concurrent stale read: the code still verifies,
    # but the conditional consume loses to the first redemption.
    second_token = _challenge(auth_manager, "sec225_backup_replay")
    clear_twofa_attempts()
    with patch.object(totp_module, "verify_backup_code", return_value=(True, 0)):
        with patch.object(db, "execute", _rigged_cas(db)):
            with pytest.raises(TwoFactorInvalidError):
                auth_manager.complete_2fa(second_token, code)

    # The session minted by the first redemption must not stay live.
    assert _live_sessions(db, user.id) == 0


def test_backup_burn_refuses_when_secret_rotated_after_snapshot(auth_manager, db):
    """The burn is bound to the verified encrypted-secret snapshot.

    A sibling rotating ``totp_secret_encrypted`` between the user-row read
    and the burn (leaving ``backup_codes_hash`` untouched) must make the
    burn a no-op: the stale caller verified a backup code against the old
    second factor and must not burn the rotated credential's code or mint
    a session over it. The backup blob alone matched, so without the
    secret predicate this redemption would have succeeded.
    """
    user, code = _make_user(auth_manager, "sec225_backup_stale_secret")
    mgr = auth_manager._get_manager()
    blob_before = mgr._db.fetch_one(
        "SELECT backup_codes_hash FROM auth_users WHERE id = ?", (user.id,)
    )["backup_codes_hash"]

    real_execute = mgr._db.execute

    def rotating_execute(sql, params=None):
        if CAS_SQL in sql:
            real_execute(
                "UPDATE auth_users SET totp_secret_encrypted = ? WHERE id = ?",
                ("ENC:rotated-secret", user.id),
            )
        return real_execute(sql, params)

    clear_twofa_attempts()
    with patch.object(mgr._db, "execute", rotating_execute):
        with pytest.raises(TwoFactorInvalidError):
            auth_manager.complete_2fa(
                _challenge(auth_manager, "sec225_backup_stale_secret"), code
            )

    row = mgr._db.fetch_one(
        "SELECT backup_codes_hash, totp_secret_encrypted FROM auth_users WHERE id = ?",
        (user.id,),
    )
    assert row["totp_secret_encrypted"] == "ENC:rotated-secret"
    # The stale burn lost its CAS: the backup code was not consumed.
    assert row["backup_codes_hash"] == blob_before


def test_wrong_backup_code_replay_does_not_revoke(auth_manager, db):
    user, code = _make_user(auth_manager, "sec225_backup_wrong")

    clear_twofa_attempts()
    first = auth_manager.complete_2fa(
        _challenge(auth_manager, "sec225_backup_wrong"), code
    )
    assert first.status is AuthStatus.SUCCESS
    assert _live_sessions(db, user.id) == 1

    # Even with the consume rigged to lose, a wrong secret fails verification
    # before the revocation branch and must not log the user out.
    wrong = code[:-1] + ("A" if code[-1] != "A" else "B")
    second_token = _challenge(auth_manager, "sec225_backup_wrong")
    clear_twofa_attempts()
    with patch.object(db, "execute", _rigged_cas(db)):
        with pytest.raises(TwoFactorInvalidError):
            auth_manager.complete_2fa(second_token, wrong)

    assert _live_sessions(db, user.id) == 1
