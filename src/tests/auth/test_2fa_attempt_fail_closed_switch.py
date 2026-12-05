"""Regression: the shared 2FA guessing limiter must honor the hard switch.

``TwoFactorMixin._check_and_record_2fa_attempt`` is the TOTP brute-force budget.
Its Valkey path is authoritative across workers, so the configured attempt count
holds fleet-wide. When the shared store is wholly unavailable it silently drops
to a bounded *process-local* dict. Under ``--scale backend=N`` that gives every
worker its own full budget, multiplying the guessing allowance by N.

The core rate-limit backends, the shared ``check_rate_limit`` helper, the
applications limiter, the antispam counter and the push/2FA route guards all
treat ``PLEXICHAT_REQUIRE_FAIL_CLOSED`` as a hard, deployment-wide switch that
forbids that per-worker degrade. This limiter ignored it. With the switch armed
and no shared store, a limiter fault must DENY; with it unset the legacy
single-instance fallback is preserved.

Run with: pytest -n 0 src/tests/auth/test_2fa_attempt_fail_closed_switch.py
"""

import pytest

from src.core.auth.exceptions import TwoFactorInvalidError
from src.core.auth.managers import twofactor as tf
from src.core.auth.managers.twofactor import TwoFactorMixin
from src.core.database.valkey_client import ValkeyOperationError


pytestmark = pytest.mark.unit

USER = 424242


@pytest.fixture
def no_shared_store(monkeypatch):
    """Model a deployment with no reachable shared limiter store."""
    import src.core.database.valkey_client as vc

    monkeypatch.setattr(vc, "get_client", lambda: None)
    monkeypatch.setattr(vc, "is_available", lambda: False)
    tf.clear_twofa_attempts()
    yield
    tf.clear_twofa_attempts()


def _check(user_id=USER, *, max_attempts=5, window_seconds=300):
    TwoFactorMixin._check_and_record_2fa_attempt(
        None, user_id, max_attempts=max_attempts, window_seconds=window_seconds
    )


def test_outage_denies_when_hard_switch_set(monkeypatch, no_shared_store):
    """A shared-store outage must deny, not mint a per-worker budget."""
    monkeypatch.setenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", "1")

    # Even the very first guess (generous budget) must be refused: there is no
    # shared counter to charge, so any allowance would be duplicated per worker.
    with pytest.raises(TwoFactorInvalidError):
        _check(max_attempts=1000)

    # No process-local budget was created for this user.
    assert USER not in tf._TWOFA_ATTEMPTS


def test_no_switch_preserves_legacy_local_fallback(monkeypatch, no_shared_store):
    """Without the hard switch the single-instance fallback still applies."""
    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", raising=False)

    _check(max_attempts=1)  # first guess is charged locally
    assert USER in tf._TWOFA_ATTEMPTS
    with pytest.raises(TwoFactorInvalidError):
        _check(max_attempts=1)  # second guess exceeds the local budget


def test_backend_fault_still_denies_when_switch_set(monkeypatch):
    """A fault on an 'available' backend already fails closed; keep it so."""
    import src.core.database.valkey_client as vc

    class FaultyStore:
        def eval_lua(self, *args, **kwargs):
            raise ValkeyOperationError("simulated backend fault")

    monkeypatch.setenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", "1")
    monkeypatch.setattr(vc, "get_client", lambda: FaultyStore())
    monkeypatch.setattr(vc, "is_available", lambda: True)
    tf.clear_twofa_attempts()

    with pytest.raises(TwoFactorInvalidError):
        _check()
    tf.clear_twofa_attempts()
