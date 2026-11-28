"""Regression: security counters must not share the token-bucket keyspace.

``ValkeyStorage`` bounds its distributed state by SCANning the whole
``ratelimit:*`` glob and deleting the soonest-expiring excess keys; its
``clear_all``/``delete_by_prefix`` delete that whole glob too. The simple
counter limiter and the 2FA guess limiter used to write their
security-critical counters under that SAME glob, so unrelated bucket traffic
on any worker could silently reset invite / admin / token-verify / 2FA guess
budgets. Those counters now live in a distinct ``counter:`` namespace while
fail-closed behaviour is unchanged.

All assertions are scalar/attribute based and use an in-memory fake client:
no real Valkey, no timing, no sleeps.
"""

import fnmatch

import pytest

from src.core.auth.managers.twofactor import TwoFactorMixin
from src.core.database.cache import rate_limit as counter_limiter
from src.core.ratelimit.storage import ValkeyStorage

pytestmark = [pytest.mark.security, pytest.mark.unit]

BUCKET_GLOB = "ratelimit:*"


class _KeyCapture:
    """Tiny fake client that records the exact keys/patterns it is given."""

    def __init__(self, *, fail: bool = False) -> None:
        self.keys_seen = []
        self.scan_patterns = []
        self.fail = fail

    def eval_lua(self, script, keys=None, args=None):
        if self.fail:
            raise counter_limiter.ValkeyOperationError("limiter store down")
        self.keys_seen.append(keys[0])
        return 1

    def keys(self, pattern):
        self.scan_patterns.append(pattern)
        return []


def test_simple_counter_key_is_outside_bucket_glob(monkeypatch) -> None:
    client = _KeyCapture()
    monkeypatch.setattr(counter_limiter, "get_client", lambda: client)
    monkeypatch.setattr(counter_limiter, "is_available", lambda: True)

    allowed, remaining = counter_limiter.check_rate_limit(
        "invites:redeem-guess:ip:203.0.113.7:user:42", 5, 60
    )

    assert allowed is True
    assert remaining == 4
    assert client.keys_seen == [
        "counter:invites:redeem-guess:ip:203.0.113.7:user:42"
    ]
    assert fnmatch.fnmatch(client.keys_seen[0], BUCKET_GLOB) is False


def test_2fa_counter_key_is_outside_bucket_glob(monkeypatch) -> None:
    import src.core.database.valkey_client as vc

    client = _KeyCapture()
    monkeypatch.setattr(vc, "get_client", lambda: client)
    monkeypatch.setattr(vc, "is_available", lambda: True)

    TwoFactorMixin._check_and_record_2fa_attempt(
        None, 42, max_attempts=5, window_seconds=60
    )

    assert client.keys_seen == ["counter:auth_2fa_attempts:42"]
    assert fnmatch.fnmatch(client.keys_seen[0], BUCKET_GLOB) is False


def test_bucket_cap_prune_scans_only_its_own_glob() -> None:
    client = _KeyCapture()
    storage = ValkeyStorage()
    storage._last_cap_check = 0.0

    storage._maybe_enforce_key_cap(client)

    assert client.scan_patterns == [BUCKET_GLOB]
    assert (
        fnmatch.fnmatch("counter:invites:redeem-guess:global", client.scan_patterns[0])
        is False
    )


def test_invite_budget_still_fails_closed_on_fault(monkeypatch) -> None:
    import utils.config as config

    client = _KeyCapture(fail=True)
    monkeypatch.setattr(counter_limiter, "get_client", lambda: client)
    monkeypatch.setattr(counter_limiter, "is_available", lambda: True)
    monkeypatch.setattr(
        config,
        "get",
        lambda section, default=None: (
            {"fail_open_on_backend_error": True}
            if section == "rate_limiting"
            else default
        ),
    )

    allowed, remaining = counter_limiter.check_rate_limit(
        "invites:redeem-guess:global", 5, 60
    )

    assert allowed is False
    assert remaining == 0
