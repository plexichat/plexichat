"""Admin AutoMod config writes must leave a privileged audit row.

PUT /admin/automod/config changes the enforcement configuration (including
which AI backend receives moderated content) but used to discard the
token-authenticated admin id and write no audit entry at all.  This suite
pins that the successful write reaches the shared admin audit sink with the
server-resolved actor and the resulting state, without echoing caller
supplied secrets.
"""

import asyncio
import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.api.routes.admin import moderation

pytestmark = [pytest.mark.security, pytest.mark.unit]

_MOD_SRC = Path(moderation.__file__).read_text(encoding="utf-8")
_ADMIN_ID = 4321


class _Req:
    client = SimpleNamespace(host="198.51.100.7")


def test_automod_config_write_reaches_shared_sink_static():
    assert "from ._audit import log_admin_mutation" in _MOD_SRC
    tree = ast.parse(_MOD_SRC)
    handler = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and n.name == "update_automod_config"
    )
    calls = set()
    stack = [handler]
    while stack:
        node = stack.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            if isinstance(child, ast.Call):
                fn = child.func
                if isinstance(fn, ast.Name):
                    calls.add(fn.id)
                elif isinstance(fn, ast.Attribute):
                    calls.add(fn.attr)
            stack.append(child)
    assert "log_admin_mutation" in calls


def test_automod_config_write_audits_server_actor(monkeypatch):
    seen, writes = [], []
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(
        moderation, "require_admin_permission", lambda r, scope: _ADMIN_ID
    )
    monkeypatch.setattr(
        moderation, "log_admin_mutation", lambda *a, **kw: seen.append((a, kw)) or True
    )
    monkeypatch.setattr(
        moderation.config, "get", lambda key, default=None: {"enabled": True}
    )
    monkeypatch.setattr(
        moderation.config, "set", lambda key, value: writes.append((key, dict(value)))
    )
    monkeypatch.setattr("src.core.automod.reload_config", lambda: None)

    body = SimpleNamespace(
        enabled=False,
        ai={
            "custom": {
                "endpoint_url": "https://mod.example/moderate",
                "api_key": "s3cr3t-audit-probe",
            }
        },
    )
    asyncio.run(moderation.update_automod_config(body, _Req()))

    assert writes == [("automod", {"enabled": False, "ai": body.ai})]
    assert len(seen) == 1, "successful config write must reach the audit sink"
    args, _kwargs = seen[0]
    assert args[0].__class__.__name__ == "_Req"
    assert args[1] == _ADMIN_ID
    assert args[2] == "config.update"
    assert args[3] == "config"
    details = args[5]
    assert details["config_key"] == "automod"
    assert details["enabled"] is False
    assert details["ai_keys_changed"] == ["custom"]
    assert "s3cr3t-audit-probe" not in repr(details)
    assert "https://mod.example/moderate" not in repr(details)
