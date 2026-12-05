"""SEC-197: the admin OTP use-once guard must not short-circuit on a secret.

``_same_otp_code`` compares the last-used TOTP code - still a live secret for
the length of TOTP's ``valid_window=1`` - against the presented code. A raw
``==`` fallback short-circuits at the first differing character and hands a
timing observer a prefix oracle, even when the sibling comparison in the same
verifier is constant time. This ratchet reads the authoritative committed
tree, rejects any raw ``==``/``!=`` involving either operand, requires a live
constant-time call, and carries a canary proving the detector sees the old
shape.
"""

import ast
import subprocess
import textwrap
from pathlib import Path

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]

ROOT = Path(__file__).resolve().parents[3]
REL = "src/core/admin/auth/otp_mixin.py"


def _committed_source() -> str:
    proc = subprocess.run(
        [
            "git",
            "--git-dir=" + str(ROOT / ".git"),
            "--work-tree=" + str(ROOT),
            "show",
            "HEAD:" + REL,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
    )
    return proc.stdout.decode("utf-8")


def _find_function(tree, name):
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == name
        ):
            return node
    return None


def _operand_names(node):
    names = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            names.add(child.id)
        elif isinstance(child, ast.Attribute):
            names.add(child.attr)
    return names


def _raw_secret_comparisons(function):
    """Raw ==/!= comparisons touching either OTP-code operand."""
    offenders = []
    for node in ast.walk(function):
        if not isinstance(node, ast.Compare):
            continue
        if not any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
            continue
        sides = [node.left] + node.comparators
        names = set().union(*(_operand_names(side) for side in sides))
        if "last_code" in names or "presented_code" in names:
            offenders.append((node.lineno, ast.unparse(node)))
    return offenders


def _constant_time_calls(function):
    calls = []
    for node in ast.walk(function):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Attribute):
            name = func.attr
        elif isinstance(func, ast.Name):
            name = func.id
        else:
            continue
        if name in {"compare_digest", "constant_time_compare"}:
            calls.append(ast.unparse(func))
    return calls


def test_detector_recognises_pre_fix_short_circuit_canary():
    """The detector must flag the exact pre-fix shape, not just pass vacuously."""
    source = textwrap.dedent(
        """
        def _same_otp_code(last_code, presented_code):
            if isinstance(last_code, str) and isinstance(presented_code, str):
                return constant_time_compare(last_code, presented_code)
            return last_code == presented_code
        """
    )
    function = _find_function(ast.parse(source), "_same_otp_code")
    assert _constant_time_calls(function), "canary: sibling CT call must be seen"
    assert _raw_secret_comparisons(function), (
        "canary: the old raw == fallback must be detected"
    )


def test_last_used_otp_code_guard_never_short_circuits():
    function = _find_function(ast.parse(_committed_source()), "_same_otp_code")
    assert function is not None, "OTP reuse guard disappeared from committed tree"
    assert _constant_time_calls(function), (
        "OTP reuse guard lost its hmac.compare_digest comparison"
    )
    assert not _raw_secret_comparisons(function), (
        "OTP reuse guard reintroduced a raw ==/!= short-circuit for a live secret"
    )
    fail_closed = [
        node
        for node in ast.walk(function)
        if isinstance(node, ast.Return)
        and isinstance(node.value, ast.Constant)
        and node.value.value is False
    ]
    assert fail_closed, "malformed (non-string) OTP values must fail closed"
