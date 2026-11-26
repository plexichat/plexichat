"""Regression: 2FA challenge expiry must fail closed on corrupt values.

A 2FA challenge token is a short-lived bearer credential. ``complete_2fa``
checked its expiry with a raw ``<`` comparison against the wall clock, so a
corrupt, units-mismatched or out-of-range expiry compared as "not yet
expired" and kept the challenge redeemable indefinitely (a non-numeric value
raised an unhandled TypeError). Route it through the shared bounded
``is_expired`` gate like every other token surface.
"""

from unittest.mock import patch

import pyotp
import pytest

from src.core.auth.exceptions import TokenExpiredError
from src.core.auth.tokens import MAX_EXPIRY_MS
from src.utils import encryption


def _make_2fa_user(auth_manager, username):
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username, f"{username}@example.com", "TestPass123!"
        )
    setup = auth_manager.setup_2fa(user.id)
    totp = pyotp.TOTP(setup.secret)
    auth_manager.confirm_2fa(user.id, totp.now())
    return user, totp


@pytest.mark.parametrize(
    "corrupt_expiry",
    [
        MAX_EXPIRY_MS + 1,  # out-of-range future epoch-ms -> "not expired"
        "not-a-number",     # corrupt/non-numeric -> unhandled TypeError
    ],
)
def test_corrupt_2fa_challenge_expiry_fails_closed(
    auth_manager, db, corrupt_expiry
):
    user, totp = _make_2fa_user(auth_manager, "guard_expiry_failclosed")
    manager = auth_manager._get_manager()
    challenge = manager._create_2fa_challenge(user.id, None, None, None)
    db.execute(
        "UPDATE auth_2fa_challenges SET expires_at = ? WHERE id = ?",
        (corrupt_expiry, challenge.id),
    )

    with pytest.raises(TokenExpiredError):
        auth_manager.complete_2fa(challenge.token, totp.now())

    count = db.fetch_one(
        "SELECT COUNT(*) AS c FROM auth_sessions WHERE user_id = ?", (user.id,)
    )
    assert count["c"] == 0
