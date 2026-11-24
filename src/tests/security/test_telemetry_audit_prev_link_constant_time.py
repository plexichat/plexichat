"""Regression: telemetry audit-chain link hashes use constant-time comparison.

``AuditChain.verify_chain`` checked each row's ``prev`` link with a plain
``!=``. For every row after genesis, ``expected_prev`` is the preceding row's
HMAC-SHA256 checksum under the restricted chain key -- a secret-derived
integrity value. A short-circuit comparison leaks a prefix/length timing oracle
to a tamperer who can submit crafted records and repeatedly observe the verdict.
The tail link (``expected_prev`` vs ``head["last_hash"]``) is the same class of
secret-derived comparison.

N1924 hardened the equivalent DSAR ``prev_hash`` link, but this sibling verifier
was left with plain ``!=``. This test pins both telemetry links to
``hmac.compare_digest`` with fail-closed type guards, and keeps the detector
honest with synthetic pre-fix/hardened shapes, a dead-helper case, an in-memory
mutation of the real handler, and a behavioural spy on a real two-row chain.
"""

from __future__ import annotations

import ast
import copy
import json
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / "src" / "core" / "telemetry" / "audit.py"

pytestmark = [pytest.mark.security, pytest.mark.unit]

FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)


def _find_verify_chain():
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    cls = next(
        (
            node
            for node in tree.body
            if isinstance(node, ast.ClassDef) and node.name == "AuditChain"
        ),
        None,
    )
    assert cls is not None, "AuditChain class missing from audit module"
    fn = next(
        (
            node
            for node in cls.body
            if isinstance(node, FUNC_TYPES) and node.name == "verify_chain"
        ),
        None,
    )
    assert fn is not None, "AuditChain.verify_chain missing"
    return fn


def _own_body_nodes(node: ast.AST):
    """Yield nodes on ``node``'s own execution path, skipping nested callables."""
    stack = [node]
    while stack:
        for child in ast.iter_child_nodes(stack.pop()):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            yield child
            stack.append(child)


def _sides(node):
    return [ast.unparse(node.left)] + [ast.unparse(c) for c in node.comparators]


def _is_prev_link(parts):
    """One operand is ``expected_prev``; the other is the row's ``prev`` link."""
    return any("expected_prev" in part for part in parts) and any(
        ("prev" in part and "expected_prev" not in part) for part in parts
    )


def _is_tail_link(parts):
    """One operand is ``expected_prev``; the other is the head's last hash."""
    return any("expected_prev" in part for part in parts) and any(
        "last_hash" in part for part in parts
    )


def _short_circuit_link_comparisons(fn):
    offenders = []
    for node in _own_body_nodes(fn):
        if not isinstance(node, ast.Compare):
            continue
        if not any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
            continue
        parts = _sides(node)
        if _is_prev_link(parts):
            offenders.append(f"line {node.lineno}: prev link {' '.join(parts)}")
        if _is_tail_link(parts):
            offenders.append(f"line {node.lineno}: tail link {' '.join(parts)}")
    return offenders


def _link_compare_digest_calls(fn):
    calls = []
    for node in _own_body_nodes(fn):
        if not (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "compare_digest"
        ):
            continue
        parts = [ast.unparse(arg) for arg in node.args]
        if _is_prev_link(parts):
            calls.append((node.lineno, "prev"))
        if _is_tail_link(parts):
            calls.append((node.lineno, "tail"))
    return calls


def test_chain_links_use_constant_time_comparison():
    """Neither chain link may use a short-circuit operator."""
    fn = _find_verify_chain()
    offenders = _short_circuit_link_comparisons(fn)
    assert not offenders, (
        "chain link compared with a short-circuit operator: " + "; ".join(offenders)
    )
    calls = _link_compare_digest_calls(fn)
    assert "prev" in {label for _, label in calls}, (
        "prev link gate has no in-handler hmac.compare_digest call"
    )
    assert "tail" in {label for _, label in calls}, (
        "tail link gate has no in-handler hmac.compare_digest call"
    )


def test_detectors_distinguish_short_circuit_from_constant_time():
    """Self-test: detectors see the pre-fix shape and the hardened shape."""
    bad = textwrap.dedent(
        """
        def verify_chain(self):
            if record.get("prev") != expected_prev:
                return False
            if expected_prev != head["last_hash"]:
                return False
            return True
        """
    )
    fn = _find_function(ast.parse(bad), "verify_chain")
    assert _short_circuit_link_comparisons(fn)
    assert not _link_compare_digest_calls(fn)

    good = textwrap.dedent(
        """
        def verify_chain(self):
            if not hmac.compare_digest(
                prev.encode("utf-8"), expected_prev.encode("utf-8")
            ):
                return False
            if not hmac.compare_digest(
                expected_prev.encode("utf-8"), head_last_hash.encode("utf-8")
            ):
                return False
            return True
        """
    )
    fn = _find_function(ast.parse(good), "verify_chain")
    assert not _short_circuit_link_comparisons(fn)
    labels = {label for _, label in _link_compare_digest_calls(fn)}
    assert labels == {"prev", "tail"}

    # A compare_digest parked in a never-called nested helper is dead evidence.
    dead = textwrap.dedent(
        """
        def verify_chain(self):
            def _never_called():
                return hmac.compare_digest(prev, expected_prev)
            return False
        """
    )
    fn = _find_function(ast.parse(dead), "verify_chain")
    assert not _link_compare_digest_calls(fn)


def _find_function(tree, name):
    return next(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, FUNC_TYPES) and node.name == name
        ),
        None,
    )


def test_real_scan_is_not_vacuous_under_in_memory_mutation():
    """Renaming compare_digest in the real handler removes the evidence."""
    fn = _find_verify_chain()
    labels = {label for _, label in _link_compare_digest_calls(fn)}
    assert labels == {"prev", "tail"}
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
    assert not _link_compare_digest_calls(clone)


def _rows(path):
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_prev_link_reaches_compare_digest(tmp_path, monkeypatch):
    """A real two-row chain routes its prev link through compare_digest."""
    from src.core.telemetry import audit as mod

    path = tmp_path / "audit.jsonl"
    chain = mod.AuditChain(
        path=str(path),
        chain_key="k" * 32,
        chain_key_id="k1",
        durable=False,
    )
    chain.append("probe.append", "u1")
    chain.append("probe.append", "u2")
    rows = _rows(path)
    assert len(rows) == 2
    prev = rows[1]["prev"]
    assert prev == rows[0]["checksum"]

    calls = []
    real = mod.hmac.compare_digest

    def spy(left, right):
        calls.append((left, right))
        return real(left, right)

    monkeypatch.setattr(mod.hmac, "compare_digest", spy)
    assert chain.verify_chain() == (True, 2, None)

    prev_bytes = prev.encode("utf-8")
    assert any(left == prev_bytes and right == prev_bytes for left, right in calls), (
        "second row's HMAC-derived prev link was never passed to compare_digest"
    )
