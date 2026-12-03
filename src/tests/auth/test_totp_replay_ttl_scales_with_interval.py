"""A TOTP replay claim must outlive the code's whole validity window.

``verify_totp_code`` accepts ``valid_window=1`` (three adjacent steps) and reads
the step ``interval`` from configuration. A code is therefore cryptographically
valid for ``(2*window + 1) * interval`` seconds. The replay claim used to carry
a hardcoded 90s TTL (3 * 30s), so any operator raising ``interval`` above 30s
left a code valid longer than its claim: the same code could be replayed inside
its validity window after the 90s claim expired.

These tests drive the real ``verify_totp_code`` with a process-local replay
cache and a pinned clock, and assert the code is still single-use when
``interval > 30``.
"""

import datetime
from unittest.mock import patch

import pyotp
import pytest

from src.core.auth import totp as totp_module
from src.core.auth.totp import TOTPReplayCache
from src.tests._conftest.totp_clock import frozen_totp_time

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _FakeClock:
    """Stand-in for the totp module's ``time`` with a controllable wall clock."""

    def __init__(self, now: int):
        self.now = float(now)

    def time(self) -> float:
        return self.now


def _config(interval: int) -> dict:
    return {
        "enabled": True,
        "issuer": "Plexichat",
        "digits": 6,
        "interval": interval,
        "backup_code_count": 10,
        "backup_code_length": 8,
        "backup_code_max_checks": 3,
    }


def _verify_at(clock, secret, code, user_id, instant):
    """Verify ``code`` with pyotp's clock and the replay wall clock pinned."""
    with frozen_totp_time(instant):
        clock.now = float(int(instant.timestamp()))
        return totp_module.verify_totp_code(
            secret,
            code,
            user_id=user_id,
            purpose="login",
            acting_user_id=user_id,
        )


def test_code_cannot_be_replayed_when_interval_exceeds_default(monkeypatch):
    """interval=60 keeps a code valid 180s; a 90s claim let it be replayed at 91s."""
    interval = 60
    user_id = 7_100_001
    cache = TOTPReplayCache(ttl_seconds=90)  # legacy hardcoded cache default
    monkeypatch.setattr(totp_module, "_replay_cache", cache)

    secret = pyotp.random_base32()
    t0 = datetime.datetime(2026, 1, 1, 0, 0, 0)
    clock = _FakeClock(int(t0.timestamp()))

    with (
        patch.object(totp_module, "get_totp_config", return_value=_config(interval)),
        patch("src.core.database.valkey_client.get_client", return_value=None),
        patch.object(totp_module, "time", clock),
    ):
        with frozen_totp_time(t0):
            code = pyotp.TOTP(secret, interval=interval).now()
        assert _verify_at(clock, secret, code, user_id, t0) is True

        later = t0 + datetime.timedelta(seconds=91)
        # Non-vacuous: the very same code is still cryptographically valid here.
        with frozen_totp_time(later):
            assert (
                pyotp.TOTP(secret, interval=interval).verify(code, valid_window=1)
                is True
            )
        # It must nevertheless be refused: single-use spans the whole window.
        assert _verify_at(clock, secret, code, user_id, later) is False, (
            "TOTP code replayed inside its validity window after the claim's "
            "hardcoded 90s TTL expired (interval=60)"
        )


def test_default_interval_single_use_is_unchanged(monkeypatch):
    """The fix must not regress the default 30s interval behaviour."""
    interval = 30
    user_id = 7_100_002
    monkeypatch.setattr(totp_module, "_replay_cache", TOTPReplayCache(ttl_seconds=90))

    secret = pyotp.random_base32()
    t0 = datetime.datetime(2026, 1, 1, 0, 0, 0)
    clock = _FakeClock(int(t0.timestamp()))

    with (
        patch.object(totp_module, "get_totp_config", return_value=_config(interval)),
        patch("src.core.database.valkey_client.get_client", return_value=None),
        patch.object(totp_module, "time", clock),
    ):
        with frozen_totp_time(t0):
            code = pyotp.TOTP(secret, interval=interval).now()
        assert _verify_at(clock, secret, code, user_id, t0) is True
        assert _verify_at(clock, secret, code, user_id, t0) is False
