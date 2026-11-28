"""Regression: the lifecycle admin module binding is hoisted once, not re-imported per request.

The force-username-change handler used to execute ``from src.core import admin``
in its own body. That binding is request-invariant, so each request paid an
identical module import dispatch that could be resolved once at import time.
The hoist changes no domain behaviour (attribute lookups still happen at call
time via the bound module object), so responses stay byte-for-byte identical.
These scalar assertions pin that the single binding exists at module scope and
that no method body re-imports it.
"""

import ast
import inspect

import pytest

from src.api.routes.admin.users import lifecycle

pytestmark = pytest.mark.unit


def test_admin_module_import_is_hoisted_once_at_module_scope():
    # Scalar assertion: exactly one binding, and it sits at module scope.
    source = inspect.getsource(lifecycle)
    hits = [
        ln for ln in source.splitlines() if ln.strip() == "from src.core import admin"
    ]
    assert len(hits) == 1
    assert hits[0] == "from src.core import admin"  # column 0 -> module scope


def test_no_lifecycle_method_reimports_admin_module():
    # Structural scalar check: zero in-method ``from src.core import admin``.
    tree = ast.parse(inspect.getsource(lifecycle))
    cls = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.ClassDef) and n.name == "LifecycleMixin"
    )
    found = 0
    for node in ast.walk(cls):
        if isinstance(node, ast.ImportFrom) and node.module == "src.core":
            if any(a.name == "admin" for a in node.names):
                found += 1
    assert found == 0


def test_hoisted_symbol_is_the_real_core_admin_module():
    # Behaviour preserved: the bound name is still src.core.admin itself.
    import src.core.admin as core_admin

    assert lifecycle.admin is core_admin
