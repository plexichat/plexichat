"""Committed-tree guard: a locked/disabled owner's API token must be denied.

Behavioural coverage lives in
``src/tests/security/test_disabled_account_api_token_cross_worker.py``. This
guard pins the enforcement to the committed tree so a stale staged copy of
``src/core/auth/managers/api_token.py`` cannot silently revert it. Every read
goes through ``git show HEAD:<path>`` -- never the working tree or the index.
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/auth/managers/api_token.py"

_HELPER_DEF = "    def _api_token_owner_active(row: Dict[str, Any]) -> bool:"
_LOCKED_DENY = "        if bool(locked):\n            return False"
_INTROSPECT_CHECK = (
    "        if not self._api_token_owner_active(row):\n            return verdict"
)
_RECHECK_CHECK = "        if not self._api_token_owner_active(dict(owner or {})):\n            return False"
_JOIN = "LEFT JOIN auth_users u ON u.id = t.created_by"

_MARKERS = {
    "helper-def": _HELPER_DEF,
    "locked-deny": _LOCKED_DENY,
    "introspect-check": _INTROSPECT_CHECK,
    "recheck-check": _RECHECK_CHECK,
}

# Each synthetic revert must be caught by the production evaluator.
_REVERTS = (
    (
        "no-locked-deny",
        _LOCKED_DENY,
        "        if bool(locked):\n            return True",
    ),
    ("no-introspect-check", _INTROSPECT_CHECK, "        pass  # owner check removed\n"),
    ("no-recheck-check", _RECHECK_CHECK, "        pass  # owner recheck removed\n"),
    ("no-owner-join", _JOIN, "-- owner join removed"),
)


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=_REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


def _committed(commit: str, path: str) -> str:
    proc = _git("show", f"{commit}:{path}")
    assert proc.returncode == 0, (
        f"cannot read committed blob {commit}:{path}: {proc.stderr.strip()}"
    )
    return proc.stdout


@pytest.fixture(scope="module")
def commit_sha() -> str:
    proc = _git("rev-parse", "HEAD")
    assert proc.returncode == 0, f"cannot resolve HEAD: {proc.stderr.strip()}"
    sha = proc.stdout.strip()
    assert sha, "git rev-parse HEAD returned an empty revision"
    return sha


def _evaluate(source: str) -> tuple[bool, str]:
    """True only when BOTH verify paths deny a locked/deleted owner."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return False, f"unparseable source: {exc}"
    cls = next(
        (
            n
            for n in tree.body
            if isinstance(n, ast.ClassDef) and n.name == "ApiTokenMixin"
        ),
        None,
    )
    if cls is None:
        return False, "ApiTokenMixin missing"
    methods = {
        n.name: n
        for n in cls.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }

    helper = methods.get("_api_token_owner_active")
    if helper is None:
        return False, "_api_token_owner_active helper missing"
    helper_src = ast.unparse(helper)
    if not all(
        s in helper_src
        for s in ("owner_account_locked", "owner_deletion_status", "return False")
    ):
        return False, "owner helper does not deny locked/deleted accounts"

    cold = methods.get("_introspect_api_access_token")
    if cold is None:
        return False, "_introspect_api_access_token missing"
    cold_src = ast.unparse(cold)
    call_idx = cold_src.find("self._api_token_owner_active(")
    secret_idx = cold_src.find("hmac.compare_digest(")
    if call_idx < 0:
        return False, "cold verify does not check the owner account state"
    if secret_idx < 0 or call_idx < secret_idx:
        return False, "owner check must follow exact-secret proof"
    if "auth_users" not in cold_src:
        return False, "cold verify does not join owner state from auth_users"

    warm = methods.get("_api_token_verdict_still_authoritative")
    if warm is None:
        return False, "_api_token_verdict_still_authoritative missing"
    warm_src = ast.unparse(warm)
    if "self._api_token_owner_active(" not in warm_src:
        return False, "warm cache-hit recheck does not enforce owner state"
    if "auth_users" not in warm_src:
        return False, "cache-hit recheck does not join owner state from auth_users"
    return True, "cold and warm verify paths both deny a disabled account owner"


@pytest.mark.parametrize("name", list(_MARKERS))
def test_pin_marker_present_in_committed_tree(name: str, commit_sha: str) -> None:
    source = _committed(commit_sha, _TARGET)
    assert _MARKERS[name] in source, (
        f"COMMITTED DISABLED-OWNER API-TOKEN PIN MISSING ({name}): a stale "
        f"staged copy may have reverted the fix"
    )


def test_committed_tree_passes_evaluator(commit_sha: str) -> None:
    ok, detail = _evaluate(_committed(commit_sha, _TARGET))
    assert ok, f"committed api_token.py fails the evaluator: {detail}"


@pytest.mark.parametrize("name,old,new", _REVERTS, ids=[r[0] for r in _REVERTS])
def test_each_pin_is_falsifiable(
    name: str, old: str, new: str, commit_sha: str
) -> None:
    source = _committed(commit_sha, _TARGET)
    assert old in source, f"revert fixture {name!r} no longer matches committed source"
    ok, detail = _evaluate(source.replace(old, new))
    assert not ok, f"synthetic revert {name!r} was not caught: {detail}"


def test_pin_registry_is_non_empty() -> None:
    assert _REVERTS and _MARKERS, "pin registry empty - guard passes vacuously"
