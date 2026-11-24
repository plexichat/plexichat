"""Regression: DSAR audit-chain prev_hash links are compared in constant time.

``DSARLog._verify_chain_impl`` checks each line's ``prev_hash`` against the
digest derived from the preceding entry. For every line after the genesis row
that expected value is the previous record's HMAC-SHA256 checksum -- a
secret-derived integrity value. Comparing it with a short-circuit ``!=`` leaks
a length/prefix oracle to a tamperer who can submit crafted lines and repeatedly
observe verification timing, undermining the tamper evidence the chain promises.

The sibling ``src.core.auth.deletion_log`` already treats *both* the prev_hash
links and the per-record checksums as integrity values that must be compared
with ``hmac.compare_digest``. This test pins the DSAR verifier to that same gate
and keeps the detector honest with self-tests and an in-memory mutation.
"""

from __future__ import annotations

import ast
import copy
import json
import textwrap
from pathlib import Path

import pytest

from src.core.dsar.audit_log import DSARLog

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "src" / "core" / "dsar" / "audit_log.py"

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _find_function(tree, name):
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == name
        ):
            return node
    return None


def _source_tree():
    return ast.parse(SOURCE.read_text(encoding="utf-8"))


def _verify_chain_impl():
    fn = _find_function(_source_tree(), "_verify_chain_impl")
    if fn is None:
        raise AssertionError("_verify_chain_impl not found")
    return fn


def _own_body_nodes(node: ast.AST):
    """Yield nodes on ``node``'s own execution path, skipping nested callables.

    Descend through statement-level nesting (``if``/``for``/``with``/``try``)
    but never into a nested function/async function/lambda: defining a helper
    that compares in constant time does not execute it.
    """
    stack = [node]
    while stack:
        for child in ast.iter_child_nodes(stack.pop()):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            yield child
            stack.append(child)


def _short_circuit_prev_hash_comparisons(fn):
    """Short-circuit ``==``/``!=`` of the two prev_hash operands."""
    offenders = []
    for node in _own_body_nodes(fn):
        if not isinstance(node, ast.Compare):
            continue
        if not any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
            continue
        sides = [ast.unparse(node.left)] + [
            ast.unparse(c) for c in node.comparators
        ]
        if "stored_prev_hash" in sides and "expected_prev_hash" in sides:
            offenders.append(f"line {node.lineno}: {' '.join(sides)}")
    return offenders


def _prev_hash_compare_digest_calls(fn):
    """Live compare_digest calls whose args cover both prev_hash operands."""
    calls = []
    for node in _own_body_nodes(fn):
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


def test_prev_hash_link_uses_constant_time_comparison():
    """The prev_hash gate uses compare_digest, never a short-circuit ==/!=."""
    function = _verify_chain_impl()
    offenders = _short_circuit_prev_hash_comparisons(function)
    assert not offenders, (
        "chain prev_hash link compared with a short-circuit operator: "
        + "; ".join(offenders)
    )
    assert _prev_hash_compare_digest_calls(function), (
        "prev_hash link gate has no in-handler hmac.compare_digest call"
    )


def test_detectors_distinguish_short_circuit_from_constant_time():
    """Self-test: the detectors see the pre-fix shape and the hardened shape."""
    bad = textwrap.dedent(
        """
        def _verify_chain_impl(self):
            if stored_prev_hash != expected_prev_hash:
                return False
            return True
        """
    )
    fn = _find_function(ast.parse(bad), "_verify_chain_impl")
    assert _short_circuit_prev_hash_comparisons(fn)
    assert not _prev_hash_compare_digest_calls(fn)

    good = textwrap.dedent(
        """
        def _verify_chain_impl(self):
            return hmac.compare_digest(
                stored_prev_hash.encode("utf-8"), expected_prev_hash.encode("utf-8")
            )
        """
    )
    fn = _find_function(ast.parse(good), "_verify_chain_impl")
    assert not _short_circuit_prev_hash_comparisons(fn)
    assert _prev_hash_compare_digest_calls(fn)

    # A compare_digest parked in a never-called nested helper is dead evidence.
    dead = textwrap.dedent(
        """
        def _verify_chain_impl(self):
            def _never_called():
                return hmac.compare_digest(stored_prev_hash, expected_prev_hash)
            return False
        """
    )
    fn = _find_function(ast.parse(dead), "_verify_chain_impl")
    assert not _prev_hash_compare_digest_calls(fn)


def test_real_scan_is_not_vacuous_under_in_memory_mutation():
    """Renaming the real handler's compare_digest calls removes the evidence."""
    fn = _verify_chain_impl()
    assert _prev_hash_compare_digest_calls(fn)
    clone = copy.deepcopy(fn)
    mutated = 0
    for node in _own_body_nodes(clone):
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "compare_digest"
            and isinstance(node.value, ast.Name)
            and node.value.id == "hmac"
        ):
            node.attr = "compare_digest_renamed"
            mutated += 1
    assert mutated >= 2
    assert not _prev_hash_compare_digest_calls(clone)


def _rows(path):
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_tampered_non_genesis_prev_hash_still_rejected(tmp_path):
    """A corrupted second-row prev_hash breaks the chain and fails closed."""
    path = tmp_path / "dsar_audit.jsonl"
    log = DSARLog(file_path=str(path), chain_key="k" * 32, chain_key_id="k1")
    log.log_event(1, "EXPORTED", "dsar_request:1")
    log.log_event(2, "EXPORTED", "dsar_request:2")
    assert log.verify_chain() == (True, 2, None)

    rows = _rows(path)
    assert rows[1]["prev_hash"] == rows[0]["checksum"]
    rows[1]["prev_hash"] = "0" * 64
    path.write_text(
        "\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8"
    )
    valid, _count, error = log.verify_chain()
    assert valid is False
    assert "prev_hash mismatch" in error
