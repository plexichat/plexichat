"""A sibling worker's AutoMod config write must reach this worker.

``AutoModManager`` keeps a process-local copy of the global AutoMod config
(``_config``) plus AI adapters and compiled rule instances derived from it.
The admin update route persists a change with ``config.set("automod", ...)``
-- which publishes through the shared config epoch -- but then calls
``automod.reload_config()`` only in the worker that served the request. Every
sibling kept enforcing its startup snapshot (``enabled``, AI credentials,
violation thresholds) until restart: a disabled AutoMod kept running and a
rotated/revoked AI key stayed live on the other workers.

The manager now compares the current source value against the one its copy
was built from on every evaluation entry point and reloads on a change.
These tests simulate the sibling by updating the live loader document exactly
as a reload after the epoch bump would surface it -- no Valkey, no sleeps.
"""

import pytest

import utils.config as config
from src.core.automod.manager import AutoModManager


class _StubDB:
    """No-op DB double; the disabled path returns before any real query."""

    def fetch_one(self, sql, params=()):
        return None

    def fetch_all(self, sql, params=()):
        return []

    def execute(self, sql, params=()):
        return None


class _SpyCompiledRules:
    """Records the reload's compiled-rule invalidation."""

    def __init__(self):
        self.cleared = 0

    def clear(self):
        self.cleared += 1


@pytest.fixture
def manager():
    return AutoModManager(_StubDB())


def _publish(monkeypatch, **changes):
    """Apply a sibling worker's committed ``automod`` section to this worker.

    ``config.set()`` on the sibling mutates the shared source and bumps the
    epoch; this worker's loader later reloads that document. Reproduce the
    resulting document value and drop the stale ``get()`` entry.
    """
    loader = config._config_instance
    current = dict(config.get("automod", {}) or {})
    current.update(changes)
    monkeypatch.setitem(loader.config, "automod", current)
    loader._invalidate_cache("automod")
    return current


def test_sibling_disable_is_observed_by_evaluation(manager, monkeypatch):
    """A disabled-on-sibling AutoMod stops evaluating here without a restart."""
    _publish(monkeypatch, enabled=True)
    manager._refresh_config_if_stale()
    assert manager._config.get("enabled") is True

    _publish(monkeypatch, enabled=False)

    result = manager.check_message(1, 1, 1, "hello")
    assert result.passed is True
    assert manager._config.get("enabled") is False


def test_sibling_change_rebuilds_derived_state(manager, monkeypatch):
    """Adapters and compiled rules from the old config are dropped."""
    _publish(monkeypatch, enabled=True)
    manager._refresh_config_if_stale()

    spy = _SpyCompiledRules()
    manager._compiled_rules = spy
    manager._ai_adapters["sentinel"] = object()

    _publish(monkeypatch, enabled=False)
    manager._refresh_config_if_stale()

    assert "sentinel" not in manager._ai_adapters
    assert spy.cleared == 1


def test_unchanged_config_does_not_reload(manager, monkeypatch):
    """The check must be cheap: no reload while the source value is stable."""
    calls = []
    real_reload = manager.reload_config

    def counting_reload():
        calls.append(1)
        real_reload()

    monkeypatch.setattr(manager, "reload_config", counting_reload)

    manager._refresh_config_if_stale()
    manager._refresh_config_if_stale()

    assert calls == []
