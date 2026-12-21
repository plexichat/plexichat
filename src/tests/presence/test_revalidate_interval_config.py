"""The online-set revalidation throttle must come from config, not a literal.

``presence.update_interval_ms`` is documented (``docs/default-config.md``)
but the revalidation pass in ``StatusMixin._revalidate_online_users_set``
used a hardcoded ``60000``. Each pass reads the cross-worker
``presence:online_users`` index and runs DB lease queries on the heartbeat
path, so the interval is both a Valkey-protection floor and a tunable.

The structural assertions below read the method's AST: the throttle
comparison must reference ``self._update_interval_ms`` and contain no numeric
literal (so ``60000`` -- or any ``60 * 1000`` rewrite -- cannot come back).
The behavioural assertions prove the resolved value actually gates passes.
No real Valkey and no sleeps.
"""

from __future__ import annotations

import ast
import inspect
import textwrap

import pytest

import src.core.presence.manager.base as base_module
import src.core.presence.manager.status as status_module
from src.core.presence.manager.base import (
    PresenceManagerBase,
    _DEFAULT_UPDATE_INTERVAL_MS,
    _MAX_UPDATE_INTERVAL_MS,
    _MIN_UPDATE_INTERVAL_MS,
)
from src.core.presence.manager.status import StatusMixin

pytestmark = pytest.mark.unit


# ---------------------------------------------------------------------------
# Structural: the hardcoded throttle constant is gone.
# ---------------------------------------------------------------------------


def _revalidate_ast() -> ast.FunctionDef:
    source = textwrap.dedent(
        inspect.getsource(StatusMixin._revalidate_online_users_set)
    )
    node = ast.parse(source).body[0]
    assert isinstance(node, ast.FunctionDef)
    return node


def _throttle_compare() -> ast.Compare:
    compares = [
        node
        for node in ast.walk(_revalidate_ast())
        if isinstance(node, ast.Compare)
        and "_online_set_revalidated_at" in ast.unparse(node)
    ]
    assert len(compares) == 1, [ast.unparse(c) for c in compares]
    return compares[0]


def test_throttle_uses_config_attribute():
    rendered = ast.unparse(_throttle_compare())
    assert "self._update_interval_ms" in rendered, rendered


def test_throttle_comparison_has_no_numeric_literal():
    compare = _throttle_compare()
    literals = [
        node.value
        for node in ast.walk(compare)
        if isinstance(node, ast.Constant)
        and isinstance(node.value, (int, float))
        and not isinstance(node.value, bool)
    ]
    assert literals == [], ast.unparse(compare)


def test_old_hardcoded_literal_is_absent_from_method():
    literals = {
        node.value
        for node in ast.walk(_revalidate_ast())
        if isinstance(node, ast.Constant) and isinstance(node.value, int)
    }
    assert 60000 not in literals


def test_default_is_the_documented_value():
    assert _DEFAULT_UPDATE_INTERVAL_MS == 60000


# ---------------------------------------------------------------------------
# Config resolution: bounded, default-preserving.
# ---------------------------------------------------------------------------


class _ConfigHarness(PresenceManagerBase):
    """Exercises the real ``__init__`` with a stub presence config."""

    def __init__(self, presence_config):
        self._config = presence_config
        super().__init__(db=object(), auth_module=None)

    def _load_config(self):
        return self._config


@pytest.mark.parametrize("raw", [0, -1, -60000, 1, _MIN_UPDATE_INTERVAL_MS - 1])
def test_tiny_interval_clamped_to_floor(raw):
    m = _ConfigHarness({"update_interval_ms": raw})
    assert m._update_interval_ms == _MIN_UPDATE_INTERVAL_MS
    # The floor leaves the broker at most one pass per second per worker.
    assert m._update_interval_ms >= 1000


@pytest.mark.parametrize("raw", [_MAX_UPDATE_INTERVAL_MS + 1, 10**12])
def test_huge_interval_clamped_to_ceiling(raw):
    m = _ConfigHarness({"update_interval_ms": raw})
    assert m._update_interval_ms == _MAX_UPDATE_INTERVAL_MS


def test_in_range_interval_preserved():
    m = _ConfigHarness({"update_interval_ms": 30_000})
    assert m._update_interval_ms == 30_000


@pytest.mark.parametrize(
    "bad",
    [None, "nope", "", True, False, 1.5, float("nan"), float("inf"), [], {}],
)
def test_malformed_interval_fails_closed_to_default(bad):
    m = _ConfigHarness({"update_interval_ms": bad})
    assert m._update_interval_ms == _DEFAULT_UPDATE_INTERVAL_MS


def test_missing_key_uses_documented_default():
    m = _ConfigHarness({})
    assert m._update_interval_ms == 60000


def test_bounds_are_explicit_module_constants():
    assert _MIN_UPDATE_INTERVAL_MS >= 1000
    assert _MAX_UPDATE_INTERVAL_MS > _MIN_UPDATE_INTERVAL_MS
    assert base_module._bounded_update_interval_ms(-5) == _MIN_UPDATE_INTERVAL_MS
    assert (
        base_module._bounded_update_interval_ms(_MAX_UPDATE_INTERVAL_MS + 1)
        == _MAX_UPDATE_INTERVAL_MS
    )


# ---------------------------------------------------------------------------
# Behavioural: the configured interval drives the pass.
# ---------------------------------------------------------------------------


class _FakeValkey:
    """SSCAN-only double: the revalidation pass must never read the set whole."""

    def __init__(self):
        self.scan_calls = 0
        self.smembers_calls = 0

    def sscan(self, key, cursor=0, count=None, match=None):
        self.scan_calls += 1
        # Empty set: the first page is the whole (empty) walk.
        return "0", []

    def smembers(self, key):
        self.smembers_calls += 1
        return set()

    def srem(self, key, *values):
        return len(values)


class _Harness(StatusMixin):
    def __init__(self, interval, now=1_000_000):
        self._db = object()
        self._presence_timeout_ms = 5000
        self._update_interval_ms = interval
        self._now = now

    def _get_timestamp(self):
        return self._now


@pytest.fixture(autouse=True)
def _reset_throttle():
    status_module.StatusMixin._online_set_revalidated_at = 0
    status_module.StatusMixin._online_set_scan_cursor = b"0"
    yield
    status_module.StatusMixin._online_set_revalidated_at = 0
    status_module.StatusMixin._online_set_scan_cursor = b"0"


def _passes(monkeypatch, interval, deltas):
    """Return the cumulative pass count after each timestamp delta."""
    fake = _FakeValkey()
    monkeypatch.setattr(status_module, "valkey_available", lambda: True)
    monkeypatch.setattr(status_module, "get_valkey_client", lambda: fake)
    pm = _Harness(interval)
    counts = []
    pm._revalidate_online_users_set()
    counts.append(fake.scan_calls)
    for delta in deltas:
        pm._now += delta
        pm._revalidate_online_users_set()
        counts.append(fake.scan_calls)
    # The pass reads the shared SET through bounded SSCAN pages only.
    assert fake.smembers_calls == 0
    return counts


def test_configured_interval_gates_passes(monkeypatch):
    # 10 s interval: 9999 ms after the first pass is still throttled, 1 ms
    # later is not.
    assert _passes(monkeypatch, 10_000, [9_999, 1]) == [1, 1, 2]


def test_larger_configured_interval_throttles_longer(monkeypatch):
    # The same timeline with the documented default stays throttled.
    assert _passes(monkeypatch, 60_000, [10_000, 50_000]) == [1, 1, 2]


def test_floor_interval_still_throttles(monkeypatch):
    # Even at the floor a zero-delta heartbeat does not repeat the pass.
    assert _passes(monkeypatch, _MIN_UPDATE_INTERVAL_MS, [0]) == [1, 1]
