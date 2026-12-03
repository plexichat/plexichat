"""Committed-tree guard: OAuth code/token expiry fails closed at verification.

``OAuth2Flow.exchange_code`` and ``OAuth2Flow.verify_access_token`` used to
compare the stored ``expires_at`` with a raw ``<`` operator against
``_current_time()``. Unlike the email-verification, passkey-challenge and
OAuth-state paths (which route the same field through the bounded, fail-closed
``is_expired``/``parse_expiry_ms`` helpers), a corrupt, non-numeric or
out-of-range (post-year-2100) expiry was treated as "not yet expired" -- a
permanent authorization code/access token (or a 500 on a non-numeric value).

This guard reads the blob straight out of ``HEAD`` with ``git show`` -- never
the working tree -- so a stale staged copy cannot silently revert the fix.
Non-vacuity is proven by reverting each gate in the committed source and
checking that the same evaluator rejects it.
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/applications/oauth/flows.py"

FUNC_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef)

_IMPORT = "from src.core.auth.tokens import is_expired"

# method -> (bounded fail-closed gate, raw comparison this fix replaces)
_GATES = {
    "exchange_code": (
        'if is_expired(code_record["expires_at"], self._current_time()):',
        'code_record["expires_at"] < self._current_time()',
    ),
    "verify_access_token": (
        'if is_expired(token_record["expires_at"], self._current_time()):',
        'token_record["expires_at"] < self._current_time()',
    ),
}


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
            if isinstance(n, ast.ClassDef) and n.name == "OAuth2Flow"
        ),
        None,
    )
    assert cls is not None, "OAuth2Flow missing from committed blob"
    fn = next(
        (n for n in cls.body if isinstance(n, FUNC_TYPES) and n.name == name),
        None,
    )
    assert fn is not None, f"{name} missing from committed blob"
    segment = ast.get_source_segment(source, fn)
    assert segment, f"cannot recover {name} source"
    return segment


def _evaluate(source: str) -> tuple[bool, str]:
    if _IMPORT not in source:
        return False, "oauth flows module no longer imports is_expired"
    for name, (gate, raw) in _GATES.items():
        try:
            segment = _method_segment(source, name)
        except (SyntaxError, AssertionError) as exc:
            return False, str(exc)
        if gate not in segment:
            return False, f"{name} lost the bounded expiry gate {gate!r}"
        if raw in segment:
            return False, f"{name} reintroduced the raw '<' expiry comparison"
    return (
        True,
        "oauth code/token verification fails closed on a corrupt/out-of-range expiry",
    )


def test_oauth_flow_expiry_gates_pinned_at_head(commit_sha: str) -> None:
    ok, detail = _evaluate(_committed(commit_sha, _TARGET))
    assert ok, detail


def test_guard_is_non_vacuous(commit_sha: str) -> None:
    source = _committed(commit_sha, _TARGET)
    assert _evaluate(source)[0], "guard precondition: committed source must pass"

    # Reverting any bounded gate to the old raw comparison must be rejected.
    for name, (gate, raw) in _GATES.items():
        reverted = source.replace(gate, f"if {raw}:", 1)
        assert reverted != source, (
            f"could not synthesize the raw-comparison revert for {name}"
        )
        ok, detail = _evaluate(reverted)
        assert not ok, f"a raw '<' expiry revert in {name} must be rejected"

        # Gutting the gate entirely must be rejected too.
        gutted = source.replace(gate, "if False:", 1)
        ok, detail = _evaluate(gutted)
        assert not ok, f"dropping the expiry gate in {name} entirely must be rejected"

    # Reintroducing a raw comparison alongside the gate must be rejected too.
    code_gate, code_raw = _GATES["exchange_code"]
    raw_alongside = source.replace(
        code_gate,
        f"if {code_raw}:\n            raise AuthorizationCodeExpiredError()\n        "
        + code_gate,
        1,
    )
    assert raw_alongside != source
    ok, detail = _evaluate(raw_alongside)
    assert not ok, "the raw '<' expiry comparison must be rejected even if added"
    assert "raw" in detail
