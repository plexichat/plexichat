"""Every 2FA step-up that verifies a 6-digit TOTP code must charge the shared,
fail-closed guessing budget.

``complete_2fa``, ``confirm_2fa`` and ``disable_2fa`` all call
``_check_and_record_2fa_attempt`` before verifying the code, so an attacker
cannot guess the second factor faster than the account-scoped budget allows.
``schedule_account_deletion`` verifies the very same 6-digit TOTP code but
never charges that budget, so anyone holding a valid session and the account
password could otherwise brute-force the second factor with no manager-level
limit at all (the ``DELETE /@me`` route carries no ``@rate_limit`` decorator
either).

Run with: pytest -n 0 src/tests/auth/test_totp_stepup_guess_budget_deletion.py
"""

import pyotp
import pytest
from unittest.mock import patch

from src.core.auth.exceptions import TwoFactorInvalidError

pytestmark = pytest.mark.unit

USER = "totp_del_budget_test"


def _wrong_code(secret):
    """A code pyotp rejects even across the +-30s validity window."""
    verifier = pyotp.TOTP(secret)
    for candidate in ("000000", "111111", "222222", "333333", "444444", "555555"):
        if not verifier.verify(candidate, valid_window=1):
            return candidate
    raise AssertionError("could not find a wrong code")


def _new_2fa_user(db, auth_manager):
    from src.utils import encryption

    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(USER, f"{USER}@example.com", "TestPass123!")
    setup = auth_manager.setup_2fa(user.id)
    totp = pyotp.TOTP(setup.secret)
    assert auth_manager.confirm_2fa(user.id, totp.now()) is True
    return user, setup.secret, totp


@pytest.fixture
def _no_valkey(monkeypatch):
    """Force the in-process (single-worker) limiter and start it clean."""
    import src.core.database.valkey_client as vc
    from src.core.auth.managers import twofactor as tf

    monkeypatch.setattr(vc, "get_client", lambda: None)
    monkeypatch.setattr(vc, "is_available", lambda: False)
    tf.clear_twofa_attempts()
    yield
    tf.clear_twofa_attempts()


def test_deletion_totp_step_up_charges_guessing_budget(db, auth_manager, _no_valkey):
    from src.core.auth.managers import twofactor as tf

    user, secret, _totp = _new_2fa_user(db, auth_manager)
    # confirm_2fa spent one slot; reset so the budget under test is pristine.
    tf.clear_twofa_attempts()
    wrong = _wrong_code(secret)

    denied = False
    for _ in range(8):
        try:
            auth_manager.schedule_account_deletion(user.id, "TestPass123!", wrong)
        except TwoFactorInvalidError as exc:
            if "Too many attempts" in str(exc):
                denied = True
                break
        # Every other outcome means another wrong guess was accepted without
        # ever reaching the budget ("Invalid 2FA code").

    assert denied, (
        "account-deletion TOTP step-up accepted 6-digit guesses without ever "
        "charging the account-scoped, fail-closed guessing budget"
    )


def test_deletion_totp_step_up_fails_closed_on_limiter_error(
    db, auth_manager, monkeypatch
):
    import src.core.database.valkey_client as vc
    from src.core.database.valkey_client import ValkeyOperationError
    from src.core.auth.managers import twofactor as tf

    user, _secret, totp = _new_2fa_user(db, auth_manager)

    class BrokenLimiter:
        def eval_lua(self, *args, **kwargs):
            raise ValkeyOperationError("simulated backend fault")

    monkeypatch.setattr(vc, "get_client", lambda: BrokenLimiter())
    monkeypatch.setattr(vc, "is_available", lambda: True)
    tf.clear_twofa_attempts()

    # A correct code must still be refused when the limiter backend is down:
    # verifying without a working budget is fail-open brute-force exposure.
    with pytest.raises(TwoFactorInvalidError):
        auth_manager.schedule_account_deletion(user.id, "TestPass123!", totp.now())
