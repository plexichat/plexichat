"""Committed-tree guard: OAuth state expiry fails closed at verification.

``OAuthStateManager.verify_state`` used to compare the stored ``expires_at``
with a raw ``<`` operator. Unlike the email-verification, reset-password,
passkey-challenge and API-token paths (which route the same field through the
bounded, fail-closed ``is_expired``/``parse_expiry_ms`` helpers), a corrupt,
units-mismatched, non-numeric or out-of-range (post-year-2100) expiry was
treated as "not yet expired" -- turning a 10-minute login CSRF state into a
permanent credential (or raising a 500 on a non-numeric value).

This guard reads the blob straight out of ``HEAD`` with ``git show`` -- never
the working tree -- so a stale staged copy cannot silently revert the fix.
Non-vacuity is proven by reverting the gate in the committed source and
checking that the same evaluator rejects it.
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/auth/oauth/state.py"

FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)

# The bounded, fail-closed gate and the import that provides it.
_GATE = 'if is_expired(row["expires_at"], now):'
_IMPORT = "from ..tokens import is_expired"
# The raw comparison this fix replaces must be gone from the verifier.
_RAW_COMPARE = 'row["expires_at"] < now'


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=_REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


@pytest.fixture(scope="module")
def commit_sha() -> str:
    proc = _git("rev-parse", "HEAD")
    assert proc.returncode == 0, f"cannot resolve HEAD: {proc.stderr.strip()}"
    sha = proc.stdout.strip()
    assert sha, "git rev-parse HEAD returned an empty revision"
    return sha


def _committed(commit: str, path: str) -> str:
    proc = _git("show", f"{commit}:{path}")
    assert proc.returncode == 0, (
        f"cannot read committed {path!r} from {commit}: {proc.stderr.strip()}"
    )
    return proc.stdout


def _method_segment(source: str, name: str) -> str:
    tree = ast.parse(source)
    cls = next(
        (
            n
            for n in tree.body
            if isinstance(n, ast.ClassDef) and n.name == "OAuthStateManager"
        ),
        None,
    )
    assert cls is not None, "OAuthStateManager missing from committed blob"
    fn = next(
        (n for n in cls.body if isinstance(n, FUNC_TYPES) and n.name == name),
        None,
    )
    assert fn is not None, f"{name} missing from committed blob"
    segment = ast.get_source_segment(source, fn)
    assert segment, f"cannot recover {name} source"
    return segment


def _evaluate(source: str) -> tuple[bool, str]:
    try:
        verify = _method_segment(source, "verify_state")
    except (SyntaxError, AssertionError) as exc:
        return False, str(exc)
    if _IMPORT not in source:
        return False, "oauth state module no longer imports is_expired from ..tokens"
    if _GATE not in verify:
        return False, f"verify_state lost the bounded expiry gate {_GATE!r}"
    if _RAW_COMPARE in verify:
        return False, "verify_state reintroduced the raw '<' expiry comparison"
    return (
        True,
        "oauth state verification fails closed on a corrupt/out-of-range expiry",
    )


def test_oauth_state_expiry_gate_pinned_at_head(commit_sha: str) -> None:
    ok, detail = _evaluate(_committed(commit_sha, _TARGET))
    assert ok, detail


def test_guard_is_non_vacuous(commit_sha: str) -> None:
    source = _committed(commit_sha, _TARGET)
    assert _evaluate(source)[0], "guard precondition: committed source must pass"

    # Reverting the bounded gate to the old raw comparison must be rejected.
    reverted = source.replace(_GATE, f"if {_RAW_COMPARE}:", 1)
    assert reverted != source, "could not synthesize the raw-comparison revert"
    ok, detail = _evaluate(reverted)
    assert not ok, "a raw '<' expiry revert must be rejected"

    # Reintroducing the raw comparison alongside the gate must be rejected too.
    raw_alongside = source.replace(
        _GATE,
        f"if {_RAW_COMPARE}:\n            return False, None, 'State token expired'\n        "
        + _GATE,
        1,
    )
    assert raw_alongside != source
    ok, detail = _evaluate(raw_alongside)
    assert not ok, "the raw '<' expiry comparison must be rejected even if added"
    assert "raw" in detail

    # Gutting the gate entirely must be rejected too.
    gutting = source.replace(_GATE, "if False:", 1)
    ok, detail = _evaluate(gutting)
    assert not ok, "dropping the expiry gate entirely must be rejected"
