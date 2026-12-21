"""Structural guards for the documented ``database.monitoring`` perf switches.

Regression: ``database.monitoring.slow_query_threshold_ms`` and
``alert_on_slow_queries`` are documented as the database-specific slow-query
gate (docs/performance.md, docs/deployment/configuration/config-database.md),
but nothing read them. Both ``Database`` and ``DatabaseMonitor`` resolved the
threshold from the request-side ``monitoring.alert_thresholds.query_time_ms``
instead, and the alert flag did not exist at all -- so an operator lowering the
threshold or turning the gate off saw no change.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

import utils.config as config
from src.config_defaults import get_default_config
from src.core.database.core import Database
from src.core.database.monitoring import (
    resolve_alert_on_slow_queries,
    resolve_slow_query_threshold_ms,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
DATABASE_DIR = REPO_ROOT / "src/core/database"


def _string_literals(path: Path) -> set:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }


def test_every_database_monitoring_default_is_read_by_database_code():
    """Each declared switch must be named somewhere in the database package.

    This is the generalised form of the regression: a key can be added to
    ``config_defaults.database.monitoring`` (and thus to the documented
    config) while no code ever reads it.
    """
    declared = get_default_config(version="structural-guard")["database"]["monitoring"]
    literals: set = set()
    for path in DATABASE_DIR.rglob("*.py"):
        literals |= _string_literals(path)

    unread = sorted(key for key in declared if key not in literals)
    assert not unread, f"database.monitoring keys declared but never read: {unread}"


def test_database_threshold_wins_over_request_side_threshold(monkeypatch):
    """The documented database block wins; the global block is not consulted."""
    calls = []

    def fake_get(key, default=None):
        calls.append(key)
        if key == "monitoring":
            return {"alert_thresholds": {"query_time_ms": 9999}}
        return default

    monkeypatch.setattr(config, "get", fake_get)

    threshold = resolve_slow_query_threshold_ms(
        {"monitoring": {"slow_query_threshold_ms": 1234}}
    )

    assert threshold == 1234
    assert "monitoring" not in calls


def test_request_side_threshold_is_only_a_fallback(monkeypatch):
    """Older installs without the database block keep their current value."""
    monkeypatch.setattr(
        config,
        "get",
        lambda key, default=None: (
            {"alert_thresholds": {"query_time_ms": 9999}}
            if key == "monitoring"
            else default
        ),
    )

    assert resolve_slow_query_threshold_ms({}) == 9999
    # A malformed block must not crash or silently disable the gate.
    assert resolve_slow_query_threshold_ms({"monitoring": "garbage"}) == 9999


@pytest.mark.parametrize(
    ("block", "expected"),
    [
        ({}, True),
        ({"alert_on_slow_queries": True}, True),
        ({"alert_on_slow_queries": False}, False),
        # Malformed values keep the documented default (enabled) rather than
        # turning the gate off by accident.
        ({"alert_on_slow_queries": "false"}, True),
        ({"alert_on_slow_queries": 0}, True),
        ({"alert_on_slow_queries": None}, True),
    ],
)
def test_alert_flag_only_explicit_false_disables(block, expected):
    assert resolve_alert_on_slow_queries({"monitoring": block}) is expected


def test_database_init_reads_documented_monitoring_block(monkeypatch):
    """The resolved values reach both the executor and the monitor."""
    db_config = {
        "type": "sqlite",
        "path": ":memory:",
        "monitoring": {
            "slow_query_threshold_ms": 1234,
            "alert_on_slow_queries": False,
        },
    }
    real_get = config.get

    def fake_get(key, default=None):
        if key == "database":
            return dict(db_config)
        if key == "monitoring":
            return {"alert_thresholds": {"query_time_ms": 9999}}
        return real_get(key, default)

    Database.reset()
    monkeypatch.setattr(config, "get", fake_get)
    try:
        db = Database()
        assert db._slow_query_threshold_ms == 1234
        assert db._alert_on_slow_queries is False
        assert db.monitor._slow_query_threshold_ms == 1234
        assert db.monitor._alert_on_slow_queries is False
    finally:
        Database.reset()


def test_slow_query_warning_is_gated_by_the_alert_switch():
    """The warning must consult the switch, not just the threshold."""
    source = (DATABASE_DIR / "core/execution.py").read_text(encoding="utf-8")
    tree = ast.parse(source)

    guards = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.If):
            continue
        warns = any(
            isinstance(sub, ast.Call)
            and isinstance(sub.func, ast.Attribute)
            and sub.func.attr == "warning"
            and sub.args
            and "Slow query" in ast.unparse(sub.args[0])
            for sub in ast.walk(node)
        )
        if warns:
            guards.append(ast.unparse(node.test))

    assert guards, "slow-query warning not found in execution.py"
    assert all("_alert_on_slow_queries" in guard for guard in guards), guards
