"""SEC-181 ratchet: chain-link comparisons in telemetry AuditChain.verify_chain.

``verify_chain`` already compared the row checksum with ``hmac.compare_digest``,
but compared the ``prev`` hash-chain link and the head commitment with raw
``!=``. Both links are secret-derived (HMAC-SHA256) integrity values, so a
short-circuiting comparison leaks a byte-by-byte forgery oracle. This module
pins every link comparison in the verifier to a guarded ``compare_digest``
call and rejects any raw ==/!= against a link. The evaluator is exercised on
the pre-fix shape so the pin cannot pass vacuously.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]

_ROOT = Path(__file__).resolve().parents[3]
_TARGET = _ROOT / "src/core/telemetry/audit.py"
_FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)
_LINK_HINTS = ("prev", "last_hash")


def _is_ct_call(node: ast.AST) -> bool:
    if not isinstance(node, ast.Call):
        return False
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr == "compare_digest"
    if isinstance(func, ast.Name):
        return func.id in ("compare_digest", "constant_time_compare")
    return False


def _own_body_nodes(root: ast.AST):
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        for child in ast.iter_child_nodes(node):
            if isinstance(child, _FUNC_TYPES + (ast.Lambda,)):
                continue
            stack.append(child)


def _mentions_link(node: ast.AST) -> bool:
    text = ast.unparse(node)
    return any(hint in text for hint in _LINK_HINTS)


def _is_str_guard(call: ast.Call, fn: ast.AST) -> bool:
    parents = {c: p for p in ast.walk(fn) for c in ast.iter_child_nodes(p)}
    node = call
    while node in parents:
        node = parents[node]
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            for sub in ast.walk(node.operand):
                if (
                    isinstance(sub, ast.Call)
                    and isinstance(sub.func, ast.Name)
                    and sub.func.id == "isinstance"
                    and len(sub.args) == 2
                    and isinstance(sub.args[1], ast.Name)
                    and sub.args[1].id == "str"
                ):
                    return True
    return False


def _evaluate(source: str) -> tuple[bool, str]:
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return False, f"source does not parse: {exc}"
    cls = next(
        (
            n
            for n in tree.body
            if isinstance(n, ast.ClassDef) and n.name == "AuditChain"
        ),
        None,
    )
    if cls is None:
        return False, "AuditChain class missing"
    fn = next(
        (
            n
            for n in cls.body
            if isinstance(n, _FUNC_TYPES) and n.name == "verify_chain"
        ),
        None,
    )
    if fn is None:
        return False, "AuditChain.verify_chain missing"

    raw = []
    ct = []
    for node in _own_body_nodes(fn):
        if (
            isinstance(node, ast.Compare)
            and any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops)
            and _mentions_link(node)
        ):
            raw.append(ast.unparse(node))
        if _is_ct_call(node) and _mentions_link(node):
            ct.append(node)

    if raw:
        return False, f"raw chain-link comparison(s) in verify_chain: {raw}"
    if len(ct) < 2:
        return False, (
            "expected guarded compare_digest for both the prev link and the head "
            f"commitment, found {[ast.unparse(c) for c in ct]}"
        )
    for call in ct:
        if not _is_str_guard(call, fn):
            return False, (
                "chain-link compare_digest call lacks an isinstance(str) guard: "
                f"{ast.unparse(call)}"
            )
    return True, "chain links compared with guarded compare_digest"


def test_telemetry_audit_chain_links_constant_time() -> None:
    ok, detail = _evaluate(_TARGET.read_text(encoding="utf-8"))
    assert ok, detail


_PRE_FIX = """
import hmac


class AuditChain:
    def verify_chain(self):
        expected_prev = "0" * 64
        record = {"checksum": "x"}
        head = {"last_hash": expected_prev}
        if record.get("prev") != expected_prev:
            return False
        if not hmac.compare_digest("x", record["checksum"]):
            return False
        if expected_prev != head["last_hash"]:
            return False
        return True
"""

_GUARDED = """
import hmac


class AuditChain:
    def verify_chain(self):
        expected_prev = "0" * 64
        record = {"checksum": "x"}
        head = {"last_hash": expected_prev}
        prev = record.get("prev")
        if not (isinstance(prev, str) and hmac.compare_digest(prev, expected_prev)):
            return False
        if not hmac.compare_digest("x", record["checksum"]):
            return False
        head_last_hash = head["last_hash"]
        if not (
            isinstance(head_last_hash, str)
            and hmac.compare_digest(expected_prev, head_last_hash)
        ):
            return False
        return True
"""


def test_pre_fix_raw_link_shape_is_rejected() -> None:
    ok, detail = _evaluate(_PRE_FIX)
    assert not ok
    assert "raw chain-link comparison" in detail


def test_guarded_link_shape_is_accepted() -> None:
    ok, detail = _evaluate(_GUARDED)
    assert ok, detail
