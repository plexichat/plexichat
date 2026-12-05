"""Media upload limits are hoisted module constants, not re-parsed per request.

``_RateLimitMixin._check_rate_limit`` runs on every media upload and the two
thumbnail helpers run on every thumbnail request.  The configured limit keys
were pulled from the config dict and coerced with ``int()`` on *every* call,
even when the key was absent and the value was a pure literal default.  The
defaults are invariant, so they are precomputed module constants and the
absent-key path returns them directly without a conversion.

An explicitly configured value is still coerced with ``int()`` exactly as
before, so a malformed limit still fails closed (raises) instead of silently
widening the guard.

Run with: pytest src/tests/media/test_upload_limit_constants_hotpath.py -q -n 0
"""

from __future__ import annotations

import builtins
from unittest.mock import patch

import pytest

from src.core.media import _rate_limit as rl
from src.core.media.exceptions import MediaError

pytestmark = pytest.mark.unit

# The literal defaults that used to be re-coerced on the per-request path.
_DEFAULT_LIMIT_VALUES = frozenset({10, 100, 512 * 1024 * 1024, 60})
# Captured before ``builtins.int`` is patched, so the filter keeps working.
_INT_TYPE = type(0)


class _FakeRateLimitManager:
    """A manager whose counters report zero usage (no limit breach)."""

    def increment_custom_usage(self, key, field, amount, ttl=None):
        return 0


class _StubManager(rl._RateLimitMixin):
    """Minimal host for the rate-limit mixin (no DB / storage needed)."""

    _rl_prefix = "test-prefix"

    def __init__(self, config):
        self._config = config

    def _ensure_ratelimit_setup(self):
        return None

    def _get_timestamp(self):
        return 1_700_000_000_000


def _default_int_conversions(callable_, *args):
    """Count ``int()`` conversions applied to a literal default value.

    Patching the constructor counts real conversions without relying on timing.
    Only calls whose argument is one of the known literal defaults are counted,
    so unrelated ``int()`` calls in the same path (timestamps, counters) are
    ignored.
    """
    real_int = builtins.int
    seen = []

    def counting_int(x=0, *args, **kwargs):
        if type(x) is _INT_TYPE and x in _DEFAULT_LIMIT_VALUES:
            seen.append(x)
        return real_int(x, *args, **kwargs)

    with patch("builtins.int", counting_int):
        callable_(*args)
    return seen


def test_default_upload_limits_are_not_reparsed_per_upload():
    """The common default path performs zero ``int()`` conversions."""
    with patch.object(
        rl.ratelimit, "get_manager", return_value=_FakeRateLimitManager()
    ):
        manager = _StubManager({"rate_limit": {"enabled": True}})
        conversions = _default_int_conversions(
            lambda: manager._check_rate_limit(user_id=42, file_size=1024)
        )
    assert conversions == []


def test_default_thumbnail_limit_is_not_reparsed_per_request():
    """Both thumbnail helpers avoid re-parsing the literal default."""
    with patch.object(
        rl.ratelimit, "get_manager", return_value=_FakeRateLimitManager()
    ):
        manager = _StubManager({"image_processing": {}})
        conversions = _default_int_conversions(manager._check_thumbnail_rate_limit, 42)
        assert conversions == []
        conversions = _default_int_conversions(manager._update_thumbnail_rate_limit, 42)
    assert conversions == []


def test_limits_are_precomputed_module_constants():
    """The invariant defaults are defined once at module scope."""
    assert rl._DEFAULT_UPLOADS_PER_MINUTE == 10
    assert rl._DEFAULT_UPLOADS_PER_HOUR == 100
    assert rl._DEFAULT_MAX_DAILY_SIZE == 512 * 1024 * 1024
    assert rl._DEFAULT_MAX_THUMBNAILS_PER_MINUTE == 60


def test_explicit_string_limit_is_still_coerced():
    """A configured value is still converted, so string config keeps working."""

    class _BusyManager(_FakeRateLimitManager):
        def increment_custom_usage(self, key, field, amount, ttl=None):
            return 3

    config = {
        "rate_limit": {
            "enabled": True,
            "uploads_per_minute": "3",  # string, must be coerced to int
        }
    }
    with patch.object(rl.ratelimit, "get_manager", return_value=_BusyManager()):
        manager = _StubManager(config)
        with pytest.raises(MediaError, match="Upload rate limit exceeded"):
            manager._check_rate_limit(user_id=42, file_size=1024)


def test_malformed_config_still_fails_closed():
    """A present-but-unparseable limit still raises (never widens the guard)."""
    config = {"rate_limit": {"enabled": True, "uploads_per_minute": None}}
    with patch.object(
        rl.ratelimit, "get_manager", return_value=_FakeRateLimitManager()
    ):
        manager = _StubManager(config)
        with pytest.raises(TypeError):
            manager._check_rate_limit(user_id=42, file_size=1024)
