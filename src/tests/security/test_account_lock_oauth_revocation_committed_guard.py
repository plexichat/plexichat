"""Committed-tree guard: account lock/ban retires live OAuth grants.

Behavioural coverage lives in
``src/tests/security/test_account_lock_revokes_oauth_grants.py``. This guard pins
the fix to the committed tree so a stale staged copy of
``src/core/admin/users.py`` cannot silently revert it. Every read goes through
``git show HEAD:<path>`` -- never the working tree or the index.
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/admin/users.py"

# Distinctive blocks that only exist in the repaired blob.
_REVOKE_LINE = '        "UPDATE app_oauth_tokens SET revoked = 1 WHERE user_id = ? AND revoked = 0",\n'
_FAIL_CLOSED_COMMENT = (
    "    # run the revoke BEFORE the lock write so a failed revoke aborts the disable\n"
)

# Synthetic reverts: each must be caught by the production evaluator.
_REVERTS = (
    (
        "no-oauth-revoke",
        _REVOKE_LINE,
        '        "UPDATE auth_users SET account_locked = 1 WHERE id = ?",\n',
    ),
    (
        "missing-user-scope",
        "app_oauth_tokens SET revoked = 1 WHERE user_id = ?",
        "app_oauth_tokens SET revoked = 1",
    ),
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
    """True only when lock_user revokes OAuth grants before the lock write."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return False, f"unparseable source: {exc}"
    fn = next(
        (
            n
            for n in tree.body
            if isinstance(n, ast.FunctionDef) and n.name == "lock_user"
        ),
        None,
    )
    if fn is None:
        return False, "lock_user missing"
    # Scope the user_id assertion to the OAuth-TOKEN revocation statement itself:
    # lock_user also revokes app_oauth_codes (and disables bot rows) by user_id,
    # so a whole-function "WHERE user_id = ?" check still passes after the token
    # scope is stripped -- leaving the missing-user-scope pin uncaught (N1907).
    revoke_stmt = next(
        (
            c.value
            for c in ast.walk(fn)
            if isinstance(c, ast.Constant)
            and isinstance(c.value, str)
            and "app_oauth_tokens" in c.value
            and "revoked = 1" in c.value
        ),
        None,
    )
    if revoke_stmt is None or "WHERE user_id = ?" not in revoke_stmt:
        return False, "lock_user does not revoke live OAuth grants by user_id"
    fn_src = ast.unparse(fn)
    revoke_idx = fn_src.find("app_oauth_tokens")
    lock_idx = fn_src.find("account_locked = 1")
    if revoke_idx < 0 or lock_idx < 0:
        return False, "lock_user missing revoke or lock write"
    if revoke_idx > lock_idx:
        return (
            False,
            "lock_user writes the lock before revoking grants (not fail-closed)",
        )
    return True, "lock_user revokes grants before the lock write"


@pytest.mark.parametrize("name", ["revoke-line", "fail-closed-comment"])
def test_pin_marker_present_in_committed_tree(name: str, commit_sha: str) -> None:
    source = _committed(commit_sha, _TARGET)
    markers = {
        "revoke-line": _REVOKE_LINE,
        "fail-closed-comment": _FAIL_CLOSED_COMMENT,
    }
    assert markers[name] in source, (
        f"COMMITTED ACCOUNT-LOCK OAUTH-REVOCATION PIN MISSING ({name}): "
        f"a stale staged copy may have reverted the fix"
    )


def test_committed_tree_passes_evaluator(commit_sha: str) -> None:
    ok, detail = _evaluate(_committed(commit_sha, _TARGET))
    assert ok, f"committed users.py fails the evaluator: {detail}"


@pytest.mark.parametrize("name,old,new", _REVERTS, ids=[r[0] for r in _REVERTS])
def test_each_pin_is_falsifiable(
    name: str, old: str, new: str, commit_sha: str
) -> None:
    source = _committed(commit_sha, _TARGET)
    assert old in source, f"revert fixture {name!r} no longer matches committed source"
    ok, detail = _evaluate(source.replace(old, new, 1))
    assert not ok, f"synthetic revert {name!r} was not caught: {detail}"


def test_pin_registry_is_non_empty() -> None:
    assert _REVERTS, "revert registry is empty - guard passes vacuously"
