"""Regression: the legacy automod default-rules backfill is lazy and opt-in.

Module init used to fetch every non-deleted server and run a rule query per
row -- O(N) eager work on the path shared by ``start`` and ``pre-flight``,
even when automod was disabled. The backfill now lives in one module-scope
helper, is gated on ``automod.enabled``, and is invoked once by the serving
lifespan after the port is bound. Config defaults and the advertised version
are unchanged.

All assertions here are scalar or attribute checks: one binding at module
scope, a zero count for a disabled feature, and no eager scan left in
``initialize_modules``.
"""

import ast
import inspect

import pytest

from src.server import initializer

pytestmark = pytest.mark.unit


def test_backfill_helper_is_one_module_scope_callable():
    tree = ast.parse(inspect.getsource(initializer))
    defs = [
        n.name
        for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef)
        and n.name == "backfill_automod_default_rules"
    ]
    assert defs == ["backfill_automod_default_rules"]
    assert callable(initializer.backfill_automod_default_rules)


def test_disabled_automod_does_no_database_work(monkeypatch):
    monkeypatch.setattr(
        initializer.config,
        "get",
        lambda key, default=None: {"enabled": False} if key == "automod" else default,
    )
    queries = []

    class FakeDB:
        def fetch_all(self, query, params=()):
            queries.append(query)
            return []

    assert initializer.backfill_automod_default_rules(FakeDB()) == 0
    assert queries == []


def test_enabled_automod_still_backfills_legacy_servers(monkeypatch):
    monkeypatch.setattr(
        initializer.config,
        "get",
        lambda key, default=None: {"enabled": True} if key == "automod" else default,
    )
    seen = []

    class FakeDB:
        def fetch_all(self, query, params=()):
            return [{"id": 11, "owner_id": 7}, {"id": 12, "owner_id": 8}]

    class FakeAutomod:
        def ensure_default_rules(self, server_id, user_id):
            seen.append((server_id, user_id))

    count = initializer.backfill_automod_default_rules(FakeDB(), FakeAutomod())
    assert count == 2
    assert seen == [(11, 7), (12, 8)]


def test_module_init_has_no_eager_server_scan():
    tree = ast.parse(inspect.getsource(initializer))
    fn = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef) and n.name == "initialize_modules"
    )
    eager = [
        n.value
        for n in ast.walk(fn)
        if isinstance(n, ast.Constant)
        and isinstance(n.value, str)
        and "FROM srv_servers" in n.value
    ]
    assert eager == []


def test_advertised_config_and_version_are_unchanged():
    import src.config_defaults as defaults
    from src.server.lifecycle import VERSION

    cfg = defaults.get_default_config(version=VERSION)
    assert cfg["application"]["version"] == VERSION
    assert cfg["api"]["version"] == VERSION
    assert VERSION.startswith("1.0.0a")
