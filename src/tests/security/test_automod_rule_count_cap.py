"""Regression: a server may only hold MAX_RULES_PER_SERVER automod rules.

limits.py bounded the lists INSIDE one rule but nothing bounded the NUMBER of
rules a manage-scope actor could create. Every message check loads and compiles
the whole per-server rule set, so an unbounded rule list inflated evaluation
cost and memory. manager.rules.create_rule now enforces the ceiling inside the
INSERT itself; both the server route and the admin route call that one write
path, so neither can bypass it.

The tests are non-vacuous: a positive control creates rules up to the cap, the
next create is refused, and raising the cap lets the same create succeed. Two
route tests drive the real handlers against the real manager.
"""

from __future__ import annotations

import ast
import asyncio
from pathlib import Path
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import HTTPException, Request

from src.api.routes.admin import moderation as admin_moderation
from src.api.routes.servers import automod as server_automod
from src.core.automod import limits as automod_limits
from src.core.automod.exceptions import RuleValidationError
from src.core.automod.manager import rules as rules_manager
from src.core.automod.models import RuleType

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_ADMIN_SRC = _REPO_ROOT / "src" / "api" / "routes" / "admin" / "moderation.py"
_SERVER_SRC = _REPO_ROOT / "src" / "api" / "routes" / "servers" / "automod.py"

KEYWORD_CONFIG = {
    "keywords": ["badword"],
    "case_sensitive": False,
    "whole_word": True,
}


def _create(manager, server_id, owner_id, name):
    return manager.create_rule(
        user_id=owner_id,
        server_id=server_id,
        name=name,
        rule_type=RuleType.KEYWORD,
        rule_config=dict(KEYWORD_CONFIG),
        actions=[{"action_type": "delete_message"}],
        _skip_authz=True,
    )


def _fill_to_cap(manager, server, owner, cap):
    existing = len(manager.get_server_rules(server.id))
    assert 0 < existing < cap
    for i in range(cap - existing):
        assert _create(manager, server.id, owner.id, f"cap-rule-{i}") is not None
    assert len(manager.get_server_rules(server.id)) == cap


def test_max_rules_constant_is_bounded():
    cap = automod_limits.MAX_RULES_PER_SERVER
    assert isinstance(cap, int) and not isinstance(cap, bool)
    assert 0 < cap <= 1_000


def test_below_cap_creation_allowed(automod_manager, test_server, monkeypatch):
    monkeypatch.setattr(rules_manager, "MAX_RULES_PER_SERVER", 6)
    server, owner = test_server
    before = len(automod_manager.get_server_rules(server.id))
    assert _create(automod_manager, server.id, owner.id, "below-cap") is not None
    assert len(automod_manager.get_server_rules(server.id)) == before + 1


def test_cap_enforced_and_not_vacuous(automod_manager, test_server, monkeypatch):
    monkeypatch.setattr(rules_manager, "MAX_RULES_PER_SERVER", 6)
    server, owner = test_server
    _fill_to_cap(automod_manager, server, owner, 6)
    with pytest.raises(RuleValidationError):
        _create(automod_manager, server.id, owner.id, "over-cap")
    assert len(automod_manager.get_server_rules(server.id)) == 6
    # Positive control: the refusal really was the ceiling, not a broken path.
    monkeypatch.setattr(rules_manager, "MAX_RULES_PER_SERVER", 7)
    assert _create(automod_manager, server.id, owner.id, "after-raise") is not None
    assert len(automod_manager.get_server_rules(server.id)) == 7


def _admin_body(server_id):
    return SimpleNamespace(
        server_id=str(server_id),
        rule_type="keyword",
        name="admin-rule",
        config=dict(KEYWORD_CONFIG),
        actions=[SimpleNamespace(model_dump=lambda: {"action_type": "delete_message"})],
        exempt_roles=None,
        exempt_channels=None,
        priority=0,
        check_all=False,
        enabled=True,
    )


def _server_body():
    return SimpleNamespace(
        rule_type="keyword",
        name="server-rule",
        config=dict(KEYWORD_CONFIG),
        actions=[SimpleNamespace(model_dump=lambda: {"action_type": "delete_message"})],
        applied_roles=None,
        exempt_roles=None,
        exempt_channels=None,
        priority=0,
        check_all=False,
        enabled=True,
    )


def _req():
    return cast(Request, SimpleNamespace(client=SimpleNamespace(host="127.0.0.1")))


def test_admin_route_cannot_bypass_cap(automod_manager, test_server, monkeypatch):
    monkeypatch.setattr(rules_manager, "MAX_RULES_PER_SERVER", 6)
    server, owner = test_server
    _fill_to_cap(automod_manager, server, owner, 6)
    monkeypatch.setattr(admin_moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(
        admin_moderation, "require_admin_permission", lambda r, p: owner.id
    )
    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            admin_moderation.create_automod_rule(_admin_body(server.id), _req())
        )
    assert exc.value.status_code == 400
    assert len(automod_manager.get_server_rules(server.id)) == 6


def test_server_route_cannot_bypass_cap(automod_manager, test_server, monkeypatch):
    monkeypatch.setattr(rules_manager, "MAX_RULES_PER_SERVER", 6)
    server, owner = test_server
    _fill_to_cap(automod_manager, server, owner, 6)
    monkeypatch.setattr(server_automod, "require_user_token", lambda u: None)

    class _Servers:
        def require_permission(self, *args, **kwargs):
            return None

    monkeypatch.setattr(server_automod.api, "get_servers", lambda: _Servers())
    # The server route's raise_mapped re-raises RuleValidationError unchanged;
    # either exception shape proves the write was refused at the cap.
    with pytest.raises((HTTPException, RuleValidationError)):
        asyncio.run(
            server_automod.create_server_automod_rule(
                str(server.id), _server_body(), SimpleNamespace(user_id=owner.id)
            )
        )
    assert len(automod_manager.get_server_rules(server.id)) == 6


def _create_rule_calls(path, func_name):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    node = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and n.name == func_name
    )
    return [
        ast.unparse(n)
        for n in ast.walk(node)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "create_rule"
    ]


@pytest.mark.parametrize(
    "path,func",
    [
        (_SERVER_SRC, "create_server_automod_rule"),
        (_ADMIN_SRC, "create_automod_rule"),
    ],
)
def test_creation_paths_have_no_unguarded_direct_write(path, func):
    """Both routes must go through the one guarded manager create path."""
    calls = _create_rule_calls(path, func)
    assert calls, f"{func} no longer delegates to automod.create_rule"
    assert all("INSERT" not in c.upper() for c in calls)
    assert "INSERT INTO automod_rules" not in path.read_text(encoding="utf-8")
