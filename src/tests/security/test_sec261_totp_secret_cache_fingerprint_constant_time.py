"""SEC-261: TOTP secret-cache fingerprint binding must be constant time.

``decrypt_totp_secret`` binds a memoised, still-live TOTP plaintext to a
SHA-256 digest of the ciphertext it came from. That gate compares two 32-byte
digests; a plain ``==`` short-circuits on the first differing byte and leaks a
prefix oracle on the 2FA verification hot path, even though the sibling
``verify_backup_code`` verifier in the same module compares in constant time.

The structural ratchet reads the checked-in source (AST, no app import),
rejects any raw ``==``/``!=`` involving the fingerprint, requires a live
constant-time comparator call, and carries a canary proving the detector sees
the pre-fix shape. A behavioural test pins cache hit/miss semantics so the
hardening cannot change what the cache does.
"""

import ast
import textwrap
from pathlib import Path

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]

ROOT = Path(__file__).resolve().parents[3]
REL = "src/core/auth/totp.py"
CT = frozenset({"compare_digest", "constant_time_compare"})


def _fn(tree, name):
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == name
        ):
            return node
    return None


def _rawwords(node):
    return set(
        [n.id for n in ast.walk(node) if isinstance(n, ast.Name)]
        + [n.attr for n in ast.walk(node) if isinstance(n, ast.Attribute)]
    )


def _raw_fingerprint_comparisons(function):
    """Raw ==/!= comparisons touching the cache fingerprint operand."""
    offenders = []
    for node in ast.walk(function):
        if not isinstance(node, ast.Compare):
            continue
        if not any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
            continue
        if "fingerprint" in _rawwords(node):
            offenders.append((node.lineno, ast.unparse(node)))
    return offenders


def _ct_calls(function):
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
        if name in CT:
            calls.append(ast.unparse(func))
    return calls


def test_detector_recognises_pre_fix_short_circuit_canary():
    old = textwrap.dedent(
        """
        def decrypt_totp_secret(encrypted_secret, user_id=None):
            fingerprint = _totp_secret_fingerprint(encrypted_secret)
            cached = _TOTP_SECRET_CACHE.get(user_id)
            if cached is not None and cached[0] == fingerprint:
                return cached[1]
        """
    )
    function = _fn(ast.parse(old), "decrypt_totp_secret")
    assert _raw_fingerprint_comparisons(function), "canary: old == must be detected"
    assert not _ct_calls(function), "canary: old shape has no constant-time call"


def test_fingerprint_binding_never_short_circuits():
    tree = ast.parse((ROOT / REL).read_text(encoding="utf-8"))
    function = _fn(tree, "decrypt_totp_secret")
    assert function is not None, "TOTP secret cache verifier disappeared"
    assert _ct_calls(function), "fingerprint binding lost its constant-time comparison"
    assert not _raw_fingerprint_comparisons(function), (
        "fingerprint binding reintroduced a raw ==/!= prefix oracle"
    )


def test_cache_hit_miss_behaviour_unchanged(monkeypatch):
    from src.core.auth import totp

    totp.clear_totp_secret_cache()
    seen = []

    def fake_decrypt(ciphertext):
        seen.append(ciphertext)
        return "PLAINTEXT:" + ciphertext

    monkeypatch.setattr(totp, "decrypt_data", fake_decrypt)
    try:
        first = totp.decrypt_totp_secret("cipher-A", 77)
        second = totp.decrypt_totp_secret("cipher-A", 77)
        assert first == second == "PLAINTEXT:cipher-A"
        assert len(seen) == 1, "same ciphertext must hit the memoised plaintext"

        rotated = totp.decrypt_totp_secret("cipher-B", 77)
        assert rotated == "PLAINTEXT:cipher-B"
        assert len(seen) == 2, "rotated ciphertext must miss the cache"

        legacy = totp.decrypt_totp_secret("cipher-A")
        assert legacy == "PLAINTEXT:cipher-A"
        assert len(seen) == 3, "no-user_id call keeps the uncached legacy path"
    finally:
        totp.clear_totp_secret_cache()
