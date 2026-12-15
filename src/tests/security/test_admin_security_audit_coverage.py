"""Every admin security mutation must reach the shared privileged audit sink.

The security router's state-changing endpoints used to change controls (IP
blocks, API tokens/scopes, banned usernames, session revocation) through core
helpers that wrote state but never produced an admin audit row.  The only
side-channel was a best-effort ``record_system_alert`` on a subset of routes,
which is neither the queryable dual file/DB admin audit log nor guaranteed to
carry the server-authoritative actor and the changed values.  This suite pins
that all mutating routes call ``log_admin_mutation`` with the actor resolved
from ``require_admin_permission`` and the relevant new/changed values.
"""

from __future__ import annotations

import asyncio
import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.api.routes.admin import security

pytestmark = [pytest.mark.security, pytest.mark.unit]

_SECURITY_SRC = Path(security.__file__).read_text(encoding="utf-8")
_MUTATING = frozenset({"post", "put", "patch", "delete"})
_ADMIN_ID = 9001


def _mutating_handlers(tree):
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for deco in node.decorator_list:
            if not isinstance(deco, ast.Call):
                continue
            fn = deco.func
            if isinstance(fn, ast.Attribute) and fn.attr in _MUTATING:
                found.append(node)
                break
    return found


def _own_call_names(node):
    names = set()
    stack = [node]
    while stack:
        parent = stack.pop()
        for child in ast.iter_child_nodes(parent):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            if isinstance(child, ast.Call):
                fn = child.func
                if isinstance(fn, ast.Name):
                    names.add(fn.id)
                elif isinstance(fn, ast.Attribute):
                    names.add(fn.attr)
            stack.append(child)
    return names


class _Req:
    client = SimpleNamespace(host="203.0.113.9")


def _sink(seen):
    def fake(request, admin_id, action, target_type, target_id=None, details=None):
        seen.update(
            request=request,
            admin_id=admin_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details,
        )
        return True

    return fake


def test_every_security_mutation_reaches_shared_sink():
    """No mutating route may change security state without an audit write."""
    assert "from ._audit import log_admin_mutation" in _SECURITY_SRC
    handlers = _mutating_handlers(ast.parse(_SECURITY_SRC))
    assert len(handlers) == 15, [h.name for h in handlers]
    missing = [
        h.name for h in handlers if "log_admin_mutation" not in _own_call_names(h)
    ]
    assert not missing, f"security mutations without admin audit: {missing}"


def test_block_ip_audit_carries_server_actor_and_changed_value(monkeypatch):
    seen, written = {}, []

    monkeypatch.setattr(security, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(security, "require_admin_permission", lambda r, p: _ADMIN_ID)
    monkeypatch.setattr(security, "log_admin_mutation", _sink(seen))
    monkeypatch.setattr("src.core.auth.block_ip", lambda *a, **k: written.append(a))

    body = SimpleNamespace(ip_address="203.0.113.7", reason="abuse", duration_hours=24)
    result = asyncio.run(security.block_ip(_Req(), body))

    assert result.success is True
    assert written == [("203.0.113.7", "abuse", _ADMIN_ID, 24)]
    assert seen, "the shared audit sink was never called"
    assert seen["admin_id"] == _ADMIN_ID
    assert seen["action"] == "security.ip.block"
    assert seen["target_type"] == "ip_address"
    assert seen["details"]["ip_address"] == "203.0.113.7"
    assert seen["details"]["duration_hours"] == 24
    assert seen["request"].client.host == "203.0.113.9"


def test_remove_scope_audit_uses_server_actor_not_body(monkeypatch):
    """A route that previously discarded admin_id now audits with it."""
    seen, removed = {}, []

    monkeypatch.setattr(security, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(security, "require_admin_permission", lambda r, p: _ADMIN_ID)
    monkeypatch.setattr(security, "log_admin_mutation", _sink(seen))
    # Step-up is covered by test_admin_token_scope_stepup.py; stub it so
    # this test stays about the audit actor.
    monkeypatch.setattr(security, "_require_admin_reauth", lambda *a, **k: None)
    monkeypatch.setattr(
        "src.core.auth.remove_api_access_token_scope",
        lambda token_id, scope_id, removed_by: removed.append(
            (token_id, scope_id, removed_by)
        )
        or True,
    )

    result = asyncio.run(security.remove_access_token_scope(_Req(), 11, 22))

    assert result.success is True
    assert removed == [(11, 22, _ADMIN_ID)]
    assert seen["admin_id"] == _ADMIN_ID
    assert seen["action"] == "security.token.scope.remove"
    assert seen["target_id"] == 22
    assert seen["details"] == {"token_id": 11}
