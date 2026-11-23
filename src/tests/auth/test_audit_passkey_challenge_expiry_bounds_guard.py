"""Committed-tree guard: passkey challenge expiry fails closed at read time.

``verify_registration`` / ``verify_authentication`` used to compare the stored
``expires_at`` with a raw ``<`` operator. Unlike ``verify_email`` / ``reset_password``
(which route the same field through the bounded, fail-closed
``is_expired``/``parse_expiry_ms`` helpers), a corrupt, units-mismatched or
out-of-range (post-year-2100) expiry was treated as "not yet expired" and a
5-minute ceremony challenge stayed live indefinitely (a non-numeric value even
raised a 500).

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
_TARGET = "src/core/auth/passkeys.py"

FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)

# The bounded, fail-closed gate and the import that provides it.
_GATE = 'if is_expired(challenge_row["expires_at"], self._get_timestamp()):'
_IMPORT = "from .tokens import is_expired"
# The raw comparison this fix replaces must be gone from both verifiers.
_RAW_COMPARE = 'challenge_row["expires_at"] < self._get_timestamp()'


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
            if isinstance(n, ast.ClassDef) and n.name == "PasskeyManager"
        ),
        None,
    )
    assert cls is not None, "PasskeyManager missing from committed blob"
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
        reg = _method_segment(source, "verify_registration")
        auth = _method_segment(source, "verify_authentication")
    except (SyntaxError, AssertionError) as exc:
        return False, str(exc)
    if _IMPORT not in source:
        return False, "passkeys module no longer imports is_expired from .tokens"
    for name, segment in (
        ("verify_registration", reg),
        ("verify_authentication", auth),
    ):
        if _GATE not in segment:
            return False, f"{name} lost the bounded expiry gate {_GATE!r}"
        if _RAW_COMPARE in segment:
            return False, f"{name} reintroduced the raw '<' expiry comparison"
    return True, "passkey challenges fail closed on a corrupt/out-of-range expiry"


def test_passkey_challenge_expiry_gate_pinned_at_head(commit_sha: str) -> None:
    ok, detail = _evaluate(_committed(commit_sha, _TARGET))
    assert ok, detail


def test_guard_is_non_vacuous(commit_sha: str) -> None:
    source = _committed(commit_sha, _TARGET)
    assert _evaluate(source)[0], "guard precondition: committed source must pass"

    # Reverting either bounded gate to the old raw comparison must be rejected.
    reverted = source.replace(
        _GATE,
        f"if {_RAW_COMPARE}:",
        1,
    )
    assert reverted != source, "could not synthesize the raw-comparison revert"
    ok, detail = _evaluate(reverted)
    assert not ok, "a raw '<' expiry revert must be rejected"

    # Reintroducing the raw comparison *alongside* the gate must be rejected too.
    raw_alongside = source.replace(
        _GATE,
        f"if {_RAW_COMPARE}:\n            raise ValueError('Challenge expired')\n        "
        + _GATE,
        1,
    )
    assert raw_alongside != source
    ok, detail = _evaluate(raw_alongside)
    assert not ok, "the raw '<' expiry comparison must be rejected even if added"
    assert "raw" in detail

    # Gutting the gate entirely must be rejected too.
    gutting = source.replace(_GATE, "if False:", 2)
    ok, detail = _evaluate(gutting)
    assert not ok, "dropping the expiry gate entirely must be rejected"
