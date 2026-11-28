"""Config-supplied presence/typing timeouts must be bounded before they feed
shared-store TTLs.

``PresenceManagerBase`` derives the TTLs written to the cross-worker
``presence:online_users`` / ``typing:*`` keys (EXPIRE) and the ``SET EX`` of
the cached presence snapshot from ``_presence_timeout_ms`` /
``_typing_timeout_ms``. Both come from config. An unbounded value of 0 or
less expires those shared keys immediately (liveness loss across nodes) and
a huge value keeps stale keys forever. They are now clamped into an explicit
module-constant range and malformed input fails closed.

Assertions are scalar/attribute-based; no real Valkey and no sleeps.
"""

import pytest

from src.core.presence.manager.base import (
    PresenceManagerBase,
    _MIN_TIMEOUT_MS,
    _MAX_TIMEOUT_MS,
    _DEFAULT_TYPING_TIMEOUT_MS,
    _DEFAULT_PRESENCE_TIMEOUT_MS,
    _bounded_timeout_ms,
)


pytestmark = pytest.mark.unit


class _Harness(PresenceManagerBase):
    """In-process harness exercising the real ``__init__`` with a stub config."""

    def __init__(self, config):
        self._config = config
        super().__init__(db=object(), auth_module=None)

    def _load_config(self):
        return self._config


def _make(config):
    return _Harness(config)


@pytest.mark.parametrize("raw", [0, -1, -60000, 1, 999])
def test_too_small_timeout_clamped_to_min(raw):
    m = _make({"timeout_ms": raw, "typing_timeout_ms": raw})
    assert m._presence_timeout_ms == _MIN_TIMEOUT_MS
    assert m._typing_timeout_ms == _MIN_TIMEOUT_MS
    # The derived EXPIRE / SET EX TTLs can never be <= 0.
    assert m._presence_timeout_ms // 1000 >= 1
    assert m._typing_timeout_ms // 1000 >= 1


@pytest.mark.parametrize("raw", [_MAX_TIMEOUT_MS + 1, 10 ** 12])
def test_huge_timeout_clamped_to_max(raw):
    m = _make({"timeout_ms": raw, "typing_timeout_ms": raw})
    assert m._presence_timeout_ms == _MAX_TIMEOUT_MS
    assert m._typing_timeout_ms == _MAX_TIMEOUT_MS


def test_in_range_timeout_preserved():
    m = _make({"timeout_ms": 300000, "typing_timeout_ms": 6000})
    assert m._presence_timeout_ms == 300000
    assert m._typing_timeout_ms == 6000


@pytest.mark.parametrize(
    "bad",
    [None, "nope", "", True, False, 1.5, float("nan"), float("inf"), [], {}],
)
def test_malformed_timeout_fails_closed_to_default(bad):
    m = _make({"timeout_ms": bad, "typing_timeout_ms": bad})
    assert m._presence_timeout_ms == _DEFAULT_PRESENCE_TIMEOUT_MS
    assert m._typing_timeout_ms == _DEFAULT_TYPING_TIMEOUT_MS


def test_missing_config_uses_defaults():
    m = _make({})
    assert m._presence_timeout_ms == _DEFAULT_PRESENCE_TIMEOUT_MS
    assert m._typing_timeout_ms == _DEFAULT_TYPING_TIMEOUT_MS


def test_bounds_are_explicit_module_constants():
    assert _MIN_TIMEOUT_MS >= 1000
    assert _MAX_TIMEOUT_MS > _MIN_TIMEOUT_MS
    assert _bounded_timeout_ms(-5, _MIN_TIMEOUT_MS) == _MIN_TIMEOUT_MS
    assert _bounded_timeout_ms(_MAX_TIMEOUT_MS + 1, _MIN_TIMEOUT_MS) == _MAX_TIMEOUT_MS
