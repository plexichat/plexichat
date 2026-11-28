"""Regression: the shared audit sink binds the permissions module once, not per audit write.

``log_admin_mutation`` used to execute ``from src.core.admin.permissions import
log_admin_action`` inside its body.  That import is request-invariant, so every
audit write paid an identical module import dispatch.  The binding is now
hoisted to module scope; the call still resolves ``log_admin_action`` through
the module at call time, so monkeypatching and serialized audit output are
unchanged.  All assertions below are scalar.
"""

import ast
import inspect
from types import SimpleNamespace

import pytest

from src.api.routes.admin import _audit

pytestmark = pytest.mark.unit


def test_permissions_module_bound_once_at_module_scope():
    source = inspect.getsource(_audit)
    hits = [
        line
        for line in source.splitlines()
        if line.strip() == "from src.core.admin import permissions as _permissions"
    ]
    assert len(hits) == 1
    assert hits[0] == "from src.core.admin import permissions as _permissions"


def test_no_function_body_reimports_permissions():
    tree = ast.parse(inspect.getsource(_audit))
    found = 0
    for fn in (
        n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        for node in ast.walk(fn):
            if isinstance(node, ast.ImportFrom) and node.module in (
                "src.core.admin.permissions",
                "src.core.admin",
            ):
                if any(
                    alias.name in ("log_admin_action", "permissions")
                    for alias in node.names
                ):
                    found += 1
    assert found == 0


def test_hoisted_binding_is_the_real_permissions_module():
    import src.core.admin.permissions as core_permissions

    assert _audit._permissions is core_permissions


def test_audit_write_forwards_arguments_and_uses_hoisted_binding(monkeypatch):
    import src.api as api

    sentinel_db = object()
    monkeypatch.setattr(api, "get_db", lambda: sentinel_db)
    calls = []

    def fake_log(db, admin_id, action, target_type, target_id, details, ip_address):
        calls.append(
            (db, admin_id, action, target_type, target_id, details, ip_address)
        )
        return True

    monkeypatch.setattr(_audit._permissions, "log_admin_action", fake_log)

    request = SimpleNamespace(client=SimpleNamespace(host="203.0.113.7"))
    result = _audit.log_admin_mutation(
        request, 9, "users.tier", "user", 42, {"note": "ok"}
    )

    assert result is True
    assert len(calls) == 1
    db, admin_id, action, target_type, target_id, details, ip_address = calls[0]
    assert db is sentinel_db
    assert admin_id == 9
    assert action == "users.tier"
    assert target_type == "user"
    assert target_id == 42
    assert details == {"note": "ok"}
    assert ip_address == "203.0.113.7"


def test_audit_write_defaults_ip_when_request_has_no_client(monkeypatch):
    import src.api as api

    monkeypatch.setattr(api, "get_db", lambda: None)
    seen = {}

    def fake_log(db, admin_id, action, target_type, target_id, details, ip_address):
        seen["ip"] = ip_address
        return False

    monkeypatch.setattr(_audit._permissions, "log_admin_action", fake_log)
    result = _audit.log_admin_mutation(SimpleNamespace(), 1, "a", "b")
    assert result is False
    assert seen["ip"] == "unknown"
