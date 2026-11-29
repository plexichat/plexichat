"""Committed-tree guard: password change/reset retires live OAuth grants.

Behavioural coverage lives in
``src/tests/auth/test_password_change_revokes_oauth_grants.py``. This guard
pins the fix to the committed tree so a stale staged copy of
``src/core/auth/managers/password.py`` cannot silently revert it. Every read
goes through ``git show HEAD:<path>`` -- never the working tree or the index.
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/auth/managers/password.py"

# Distinctive blocks that only exist in the repaired blob.
_CHANGE_CALL = (
    "            # Retire OAuth grants BEFORE the hash write so a failed revoke\n"
    "            # aborts the change instead of leaving a stale bearer credential\n"
    "            # live; the shared transaction makes that revoke atomic with the\n"
    "            # credential write.\n"
    "            self._revoke_oauth_tokens(user_id)\n"
)
_RESET_CALL = (
    "            # The reset is a credential transition: consume every live OAuth grant\n"
    "            # before the hash write (fail closed if the revoke cannot be written).\n"
    '            self._revoke_oauth_tokens(rec["user_id"])\n'
)
_HELPER_SQL = (
    '            "UPDATE app_oauth_tokens SET revoked = 1 WHERE user_id = ? '
    'AND revoked = 0",'
)
_HELPER_DEF = "    def _revoke_oauth_tokens(self, user_id: int) -> None:"

# Synthetic reverts: each must be caught by the production evaluator.
_REVERTS = (
    (
        "no-helper-sql",
        _HELPER_SQL,
        '            "UPDATE app_oauth_tokens SET revoked = 0 WHERE user_id = ? '
        'AND revoked = 0",',
    ),
    ("no-change-call", _CHANGE_CALL, "        pass  # oauth revoke removed\n"),
    ("no-reset-call", _RESET_CALL, "        pass  # oauth revoke removed\n"),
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
    """True only when BOTH password-change paths revoke grants before the hash."""
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        return False, f"unparseable source: {exc}"
    cls = next(
        (
            n
            for n in tree.body
            if isinstance(n, ast.ClassDef) and n.name == "PasswordMixin"
        ),
        None,
    )
    if cls is None:
        return False, "PasswordMixin missing"
    methods = {
        n.name: n
        for n in cls.body
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    helper = methods.get("_revoke_oauth_tokens")
    if helper is None:
        return False, "_revoke_oauth_tokens helper missing"
    helper_src = ast.unparse(helper)
    if not all(
        s in helper_src
        for s in ("app_oauth_tokens", "revoked = 1", "WHERE user_id = ?")
    ):
        return False, "helper does not revoke live grants by user_id (fail closed)"

    for name in ("change_password", "reset_password"):
        fn = methods.get(name)
        if fn is None:
            return False, f"{name} missing"
        fn_src = ast.unparse(fn)
        call_idx = fn_src.find("self._revoke_oauth_tokens(")
        hash_idx = fn_src.find("UPDATE auth_users SET password_hash")
        if call_idx < 0:
            return False, f"{name} does not call _revoke_oauth_tokens"
        if hash_idx < 0:
            return False, f"{name} does not write the password hash"
        if call_idx > hash_idx:
            return False, f"{name} writes the hash before revoking OAuth grants"
    return True, "both password-change paths revoke grants before the hash write"


@pytest.mark.parametrize(
    "name",
    ["helper-def", "helper-sql", "change-call", "reset-call"],
)
def test_pin_marker_present_in_committed_tree(name: str, commit_sha: str) -> None:
    source = _committed(commit_sha, _TARGET)
    markers = {
        "helper-def": _HELPER_DEF,
        "helper-sql": _HELPER_SQL,
        "change-call": _CHANGE_CALL,
        "reset-call": _RESET_CALL,
    }
    assert markers[name] in source, (
        f"COMMITTED OAUTH-REVOCATION PIN MISSING ({name}): a stale staged copy "
        f"may have reverted the fix"
    )


def test_committed_tree_passes_evaluator(commit_sha: str) -> None:
    ok, detail = _evaluate(_committed(commit_sha, _TARGET))
    assert ok, f"committed password.py fails the evaluator: {detail}"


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
