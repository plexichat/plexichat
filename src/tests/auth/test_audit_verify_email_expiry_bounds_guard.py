"""Committed-tree guard: email-verification expiry fails closed at read time.

``verify_email`` used to compare the stored ``expires_at`` with a raw ``<``
operator. Unlike ``reset_password`` (which routes the same field through the
bounded, fail-closed ``is_expired``/``parse_expiry_ms`` helpers), a corrupt,
units-mismatched or out-of-range expiry was treated as "not yet expired" and a
24h verification link became a permanent account-verification credential.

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
_TARGET = "src/core/auth/managers/registration.py"

FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)

# The bounded, fail-closed gate and the import that provides it.
_GATE = "if used or is_expired(expires_at, now):"
_IMPORT = "from ..tokens import create_email_token, is_expired, parse_token, verify_token_hash"
# The raw comparison this fix replaces must be gone from verify_email.
_RAW_COMPARE = "expires_at < now"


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


def _verify_email_source(source: str) -> str:
    tree = ast.parse(source)
    cls = next(
        (
            n
            for n in tree.body
            if isinstance(n, ast.ClassDef) and n.name == "RegistrationMixin"
        ),
        None,
    )
    assert cls is not None, "RegistrationMixin missing from committed blob"
    fn = next(
        (n for n in cls.body if isinstance(n, FUNC_TYPES) and n.name == "verify_email"),
        None,
    )
    assert fn is not None, "verify_email missing from committed blob"
    segment = ast.get_source_segment(source, fn)
    assert segment, "cannot recover verify_email source"
    return segment


def _evaluate(source: str) -> tuple[bool, str]:
    try:
        segment = _verify_email_source(source)
    except (SyntaxError, AssertionError) as exc:
        return False, str(exc)
    if _IMPORT not in source:
        return False, "verify_email module no longer imports is_expired from ..tokens"
    if _RAW_COMPARE in segment:
        return False, "verify_email reintroduced the raw 'expires_at < now' comparison"
    if _GATE not in segment:
        return False, f"verify_email lost the bounded expiry gate {_GATE!r}"
    return True, "verify_email fails closed on a corrupt/out-of-range expiry"


def test_verify_email_expiry_gate_pinned_at_head(commit_sha: str) -> None:
    ok, detail = _evaluate(_committed(commit_sha, _TARGET))
    assert ok, detail


def test_guard_is_non_vacuous(commit_sha: str) -> None:
    source = _committed(commit_sha, _TARGET)
    assert _evaluate(source)[0], "guard precondition: committed source must pass"

    # Revert only the expiry gate to the old raw comparison.
    reverted = source.replace(
        _GATE,
        "if used or expires_at is None or " + _RAW_COMPARE + ":",
        1,
    )
    assert reverted != source, "could not synthesize the raw-comparison revert"
    ok, detail = _evaluate(reverted)
    assert not ok, "a raw 'expires_at < now' revert must be rejected"
    assert "raw" in detail

    # Dropping the gate entirely is rejected too.
    gutting = source.replace(_GATE, "if used:", 1)
    ok, detail = _evaluate(gutting)
    assert not ok, "dropping the expiry gate entirely must be rejected"
