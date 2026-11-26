"""Regression: admin OTP challenge expiry must fail closed on corrupt values.

``_validate_otp_challenge`` used a raw ``<`` against the wall clock, so a
corrupt/out-of-range expiry compared as "not yet expired" and kept the admin
second-factor challenge redeemable indefinitely (a non-numeric value raised an
unhandled TypeError). Route it through the shared bounded ``is_expired`` gate.
"""

import time

import pytest

from src.core.admin.auth import helpers as h
from src.core.auth.tokens import MAX_EXPIRY_MS

pytestmark = [pytest.mark.unit, pytest.mark.security]


@pytest.fixture(autouse=True)
def _isolate_claim(monkeypatch):
    """Force the process-local single-use guard and reset it each test."""
    import src.core.database.valkey_client as vc

    monkeypatch.setattr(vc, "get_client", lambda: None)
    monkeypatch.setattr(vc, "is_available", lambda: False)
    guard = getattr(h, "_OTP_CHALLENGE_CLAIM_GUARD", None)
    if guard is not None:
        guard.clear()
    yield
    if guard is not None:
        guard.clear()


def _cached_challenge(monkeypatch, expires_at, admin_id=7, is_setup=False):
    """Make the cache return one challenge payload with a chosen expiry."""

    def cache_get(key):
        return {
            "admin_id": admin_id,
            "is_setup": is_setup,
            "expires_at": expires_at,
        }

    monkeypatch.setattr("src.core.database.cache_get", cache_get)


@pytest.mark.parametrize(
    "corrupt_expiry",
    [
        MAX_EXPIRY_MS + 1,  # out-of-range future -> raw `<` says "not expired"
        "not-a-number",     # corrupt/non-numeric -> raw `<` raises TypeError
    ],
)
def test_corrupt_admin_otp_challenge_expiry_fails_closed(
    monkeypatch, corrupt_expiry
):
    _cached_challenge(monkeypatch, corrupt_expiry)

    assert h._validate_otp_challenge("challenge-token", 7, is_setup=False) is False


def test_admin_otp_challenge_expiry_gate_keeps_normal_behavior(monkeypatch):
    now = int(time.time())
    _cached_challenge(monkeypatch, now + 60)
    assert h._validate_otp_challenge("live-token", 7, is_setup=False) is True

    _cached_challenge(monkeypatch, now - 60)
    assert h._validate_otp_challenge("expired-token", 7, is_setup=False) is False
