"""Verify-time ``token_verify_rate_limit`` re-reads must stay bounded.

Both session-verifier mirrors (``VerificationMixin`` and the legacy-parity
``LifecycleMixin``) resolved the per-IP guess budget with a bare ``int()``:

- junk strings raised ``ValueError`` and ``float("inf")``/``nan`` raised
  ``OverflowError``/``ValueError`` on every verification (the ``int()``
  conversion ran before the limiter);
- huge finite values slipped past ``int()`` and minted an effectively
  unbounded guessing budget, only to be rejected downstream by the
  limiter's own bound as an uncaught ``HardeningViolation``;
- negative values likewise crashed downstream instead of failing closed.

Resolution now goes through ``bounded_token_verify_rate_limit``: legitimate
values pass through, absent/falsy values keep the historical disabled
semantics, and truthy malformed/out-of-range values fall back to the
shipped 100/min default.

Run with: pytest -n 0 src/tests/security/test_token_verify_rate_limit_config_bounds.py
"""

from __future__ import annotations

from typing import Any

import pytest

from src.core.auth.managers.session.lifecycle import LifecycleMixin
from src.core.auth.managers.session.verification import VerificationMixin
from src.core.auth.session_lifetime import bounded_token_verify_rate_limit

pytestmark = [pytest.mark.security, pytest.mark.unit]

_TOKEN = "123456789." + "a" * 43
_IP = "203.0.113.7"

_BAD_LIMITS = [
    True,
    "junk",
    ["100"],
    {"per_minute": 100},
    float("inf"),
    float("-inf"),
    float("nan"),
    -1,
    -720,
    1_000_001,
    10**9,
    10**30,
    1e308,
]

_GOOD_LIMITS = [
    (1, 1),
    (5, 5),
    (100, 100),
    (1_000_000, 1_000_000),
    ("100", 100),
    (100.0, 100),
]

_DISABLED_LIMITS = [None, False, 0, 0.0, ""]


@pytest.mark.parametrize("bad", _BAD_LIMITS)
def test_bad_rate_limit_fails_closed_to_default(bad):
    assert bounded_token_verify_rate_limit(bad) == 100


@pytest.mark.parametrize(("raw", "expected"), _GOOD_LIMITS)
def test_legitimate_rate_limit_preserved(raw, expected):
    assert bounded_token_verify_rate_limit(raw) == expected


@pytest.mark.parametrize("disabled", _DISABLED_LIMITS)
def test_absent_or_falsy_rate_limit_stays_disabled(disabled):
    assert bounded_token_verify_rate_limit(disabled) is None


class _Sentinel:
    expires_at = None


def _stub(mixin: type, config: Any):
    class _Stub(mixin):  # type: ignore[valid-type, misc]
        def _verify_token(self, token, ip_address=None, user_agent=None):
            return _Sentinel()

    stub = object.__new__(_Stub)
    stub._config = config
    return stub


def _run(monkeypatch, mixin, config):
    captured: dict[str, Any] = {}

    def fake_check_rate_limit(*, key, limit, window_seconds):
        captured["limit"] = limit
        captured["window_seconds"] = window_seconds
        return True, limit

    monkeypatch.setattr(
        "src.core.database.cache.check_rate_limit", fake_check_rate_limit
    )
    result = _stub(mixin, config).verify_token(_TOKEN, ip_address=_IP)
    assert isinstance(result, _Sentinel)
    return captured


_MIXINS = [VerificationMixin, LifecycleMixin]


@pytest.mark.parametrize("mixin", _MIXINS)
@pytest.mark.parametrize("bad", _BAD_LIMITS)
def test_verify_with_bad_rate_limit_uses_bounded_default(monkeypatch, mixin, bad):
    captured = _run(
        monkeypatch, mixin, {"security": {"token_verify_rate_limit": bad}}
    )
    assert captured["limit"] == 100
    assert captured["window_seconds"] == 60


@pytest.mark.parametrize("mixin", _MIXINS)
@pytest.mark.parametrize(("raw", "expected"), _GOOD_LIMITS)
def test_verify_with_legitimate_rate_limit_preserved(monkeypatch, mixin, raw, expected):
    captured = _run(
        monkeypatch, mixin, {"security": {"token_verify_rate_limit": raw}}
    )
    assert captured["limit"] == expected


@pytest.mark.parametrize("mixin", _MIXINS)
@pytest.mark.parametrize("disabled", _DISABLED_LIMITS)
def test_verify_with_disabled_rate_limit_skips_limiter(monkeypatch, mixin, disabled):
    captured = _run(
        monkeypatch, mixin, {"security": {"token_verify_rate_limit": disabled}}
    )
    assert captured == {}


@pytest.mark.parametrize("mixin", _MIXINS)
@pytest.mark.parametrize(
    "config",
    [
        {},
        {"security": None},
        {"security": "junk"},
        {"security": ["token_verify_rate_limit"]},
    ],
)
def test_verify_with_non_dict_security_block_skips_limiter(monkeypatch, mixin, config):
    captured = _run(monkeypatch, mixin, config)
    assert captured == {}
