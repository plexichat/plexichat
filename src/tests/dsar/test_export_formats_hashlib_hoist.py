"""Scalar regressions for the hoisted hashlib import in DSAR export checksums.

The test reads ``export_formats.py`` as source instead of importing
``src.core.dsar``: importing the package pulls in sibling modules that may be
mid-change in a concurrent fix wave, which is unrelated to this hot path.
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path

SRC = Path(__file__).resolve().parents[2] / "core" / "dsar" / "export_formats.py"


def _source_tree() -> ast.Module:
    return ast.parse(SRC.read_text(encoding="utf-8"))


def _checksum_fn(tree: ast.Module) -> ast.FunctionDef:
    return next(
        node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == "_checksum"
    )


def test_hashlib_bound_once_at_module_scope():
    """hashlib is imported exactly once, at module scope (hoisted out of the hot path)."""
    tree = _source_tree()
    hits = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        and any(alias.name == "hashlib" for alias in node.names)
    ]
    assert len(hits) == 1
    assert hits[0] in tree.body


def test_checksum_body_has_no_per_call_import():
    """_checksum no longer re-imports hashlib on every export."""
    nested = [
        node
        for node in ast.walk(_checksum_fn(_source_tree()))
        if isinstance(node, (ast.Import, ast.ImportFrom))
    ]
    assert nested == []


def test_checksum_return_expression_is_byte_identical():
    """Executing the exact source return expression yields the same digest bytes."""
    fn = _checksum_fn(_source_tree())
    ret = next(node for node in ast.walk(fn) if isinstance(node, ast.Return))
    expr = ast.fix_missing_locations(ast.Expression(body=ret.value))
    payload = b"dsar export payload \x00\xff"
    got = eval(
        compile(expr, str(SRC), "eval"), {"hashlib": hashlib}, {"data": payload}
    )
    assert got == hashlib.sha256(payload).hexdigest()
    assert len(got) == 64
