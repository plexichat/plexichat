"""Regression: replay of a consumed 2FA challenge revokes its session family.

``complete_2fa`` used to detect a replayed (already-used) challenge by reading
``used`` before it verified the challenge secret, and it only reported the
replay: the session minted by the first redemption stayed live. Mirror the
OAuth code/refresh replay family revocation: verify the secret in constant
time first, then revoke every live session for the account on an authenticated
replay. A wrong secret must fail before any revocation (no guess-triggered
user-wide logout / challenge-state oracle).
"""

from unittest.mock import patch

import pyotp
import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.models import AuthStatus
from src.core.auth.tokens import generate_token_secret, parse_token
from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _make_2fa_user(auth_manager, username):
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username, f"{username}@example.com", "TestPass123!"
        )
    setup = auth_manager.setup_2fa(user.id)
    totp = pyotp.TOTP(setup.secret)
    auth_manager.confirm_2fa(user.id, totp.now())
    return user, totp


def _login_challenge(auth_manager, username):
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(username, "TestPass123!")
    assert result.status == AuthStatus.TWO_FACTOR_REQUIRED
    return result


def _live_sessions(db, user_id):
    row = db.fetch_one(
        "SELECT COUNT(*) AS c FROM auth_sessions "
        "WHERE user_id = ? AND revoked = 0",
        (user_id,),
    )
    return row["c"]


def test_challenge_replay_revokes_derived_session_family(auth_manager, db):
    user, totp = _make_2fa_user(auth_manager, "sec178_replay_user")
    first = _login_challenge(auth_manager, "sec178_replay_user")
    token = first.challenge_token

    result = auth_manager.complete_2fa(token, totp.now())
    assert result.status is AuthStatus.SUCCESS
    assert _live_sessions(db, user.id) == 1

    # Authenticated replay of the consumed challenge (correct challenge secret).
    with pytest.raises(TokenInvalidError):
        auth_manager.complete_2fa(token, totp.now())

    # The session minted by the first redemption must not stay live.
    assert _live_sessions(db, user.id) == 0


def test_wrong_secret_replay_does_not_revoke(auth_manager, db):
    user, totp = _make_2fa_user(auth_manager, "sec178_wrong_user")
    first = _login_challenge(auth_manager, "sec178_wrong_user")
    token = first.challenge_token

    result = auth_manager.complete_2fa(token, totp.now())
    assert result.status is AuthStatus.SUCCESS
    assert _live_sessions(db, user.id) == 1

    cid = parse_token(token)["id"]
    wrong_token = f"2fa.{cid}.{generate_token_secret(32)}"
    with pytest.raises(TokenInvalidError):
        auth_manager.complete_2fa(wrong_token, totp.now())

    # A guessed/wrong secret must never trigger family-wide revocation.
    assert _live_sessions(db, user.id) == 1
