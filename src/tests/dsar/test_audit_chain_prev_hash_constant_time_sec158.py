"""Regression: DSAR audit-chain prev_hash links use constant-time comparison.

The verifier checks each line's ``prev_hash`` against the digest derived from
the preceding entry. For every non-genesis row that expected value is the
previous record's HMAC-SHA256 checksum -- a secret-derived integrity value. A
short-circuit ``!=`` leaks a length/prefix timing oracle to a tamperer who can
submit crafted lines, undermining the tamper evidence the chain promises. This
test pins the prev_hash gate to ``hmac.compare_digest``.
"""

from __future__ import annotations

import ast
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "src" / "core" / "dsar" / "audit_log.py"

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _fn(tree, name):
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == name
        ):
            return node
    return None


def _own_body(node):
    """Yield nodes on node's own path, skipping nested callables."""
    stack = [node]
    while stack:
        for child in ast.iter_child_nodes(stack.pop()):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            yield child
            stack.append(child)


def _offenders(fn):
    bad = []
    for node in _own_body(fn):
        if not isinstance(node, ast.Compare):
            continue
        if not any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
            continue
        sides = [ast.unparse(node.left)] + [ast.unparse(c) for c in node.comparators]
        if "stored_prev_hash" in sides and "expected_prev_hash" in sides:
            bad.append(f"line {node.lineno}: {' '.join(sides)}")
    return bad


def _compare_digest_calls(fn):
    calls = []
    for node in _own_body(fn):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "compare_digest"
        ):
            args = [ast.unparse(a) for a in node.args]
            if any("stored_prev_hash" in a for a in args) and any(
                "expected_prev_hash" in a for a in args
            ):
                calls.append(node.lineno)
    return calls


def test_prev_hash_link_uses_compare_digest():
    fn = _fn(ast.parse(SOURCE.read_text(encoding="utf-8")), "_verify_chain_impl")
    assert fn is not None, "_verify_chain_impl not found"
    assert not _offenders(fn), (
        "prev_hash link compared with short-circuit ==/!=: " + "; ".join(_offenders(fn))
    )
    assert _compare_digest_calls(fn), (
        "prev_hash gate has no in-handler hmac.compare_digest call"
    )


def test_detectors_distinguish_pre_fix_from_hardened_shape():
    bad = textwrap.dedent(
        """
        def _verify_chain_impl(self):
            if stored_prev_hash != expected_prev_hash:
                return False
            return True
        """
    )
    fn = _fn(ast.parse(bad), "_verify_chain_impl")
    assert _offenders(fn)
    assert not _compare_digest_calls(fn)

    good = textwrap.dedent(
        """
        def _verify_chain_impl(self):
            return hmac.compare_digest(
                stored_prev_hash.encode("utf-8"), expected_prev_hash.encode("utf-8")
            )
        """
    )
    fn = _fn(ast.parse(good), "_verify_chain_impl")
    assert not _offenders(fn)
    assert _compare_digest_calls(fn)

    dead = textwrap.dedent(
        """
        def _verify_chain_impl(self):
            def _never_called():
                return hmac.compare_digest(stored_prev_hash, expected_prev_hash)
            return False
        """
    )
    fn = _fn(ast.parse(dead), "_verify_chain_impl")
    assert not _compare_digest_calls(fn), (
        "a dead nested helper is not a live comparison"
    )
