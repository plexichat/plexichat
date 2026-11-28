"""OAuth access-token verification must re-check the owner's live account state.

``refresh_token`` and ``exchange_code`` both gate through
``_require_code_owner_active`` before handing out a grant, but the credential
that actually authenticates API calls -- ``verify_access_token`` -- had no such
gate. The admin status-toggle disable writes ``account_locked = 1`` straight
into ``auth_users`` without revoking ``app_oauth_tokens``, so an access token
minted before the disable kept authenticating a disabled (or being-deleted)
account on every worker for the rest of its lifetime.

The sibling-worker test commits the disable through a distinct ``Database``
handle so an in-process cache trick cannot satisfy it, and a committed-tree pin
ratchets the source fix in (the file is read from ``HEAD``, never the worktree).
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path
from typing import Any, cast

import pytest

from src.core.applications.exceptions import InvalidGrantError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret

pytestmark = pytest.mark.auth

REDIRECT = "https://client.example.test/oauth/callback"
_CONFIG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}
_REPO_ROOT = Path(__file__).resolve().parents[3]
_FLOWS_PATH = "src/core/applications/oauth/flows.py"


def _flow(db: Any) -> OAuth2Flow:
    return OAuth2Flow(db, _CONFIG)


def _app_with_secret(app_manager: Any, owner_id: int) -> tuple[Any, str]:
    app = app_manager.create_application(
        owner_id=owner_id, name="Access-gate App", redirect_uris=[REDIRECT]
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    return app, secret


def _last_used(db: Any, token_id: int) -> Any:
    row = db.fetch_one(
        "SELECT last_used_at FROM app_oauth_tokens WHERE id = ?", (token_id,)
    )
    return row["last_used_at"] if row else None


class TestAccessOwnerState:
    def test_status_toggle_lock_denies_access_from_sibling_worker(
        self, db, app_manager, test_user
    ) -> None:
        """A committed cross-worker disable must deny a live access token."""
        from src.core.database import Database

        app, secret = _app_with_secret(app_manager, test_user.id)
        flow = _flow(db)

        code = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        token = flow.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)

        sibling_db = Database()
        try:
            sibling = _flow(sibling_db)
            # Non-vacuity: verification succeeds while the owner is live, on
            # both the issuing worker and the sibling worker.
            assert (
                flow.verify_access_token(token.access_token)["user_id"] == test_user.id
            )
            assert (
                sibling.verify_access_token(token.access_token)["user_id"]
                == test_user.id
            )
            used_before = _last_used(db, token.id)

            # Admin status-toggle writes account_locked=1 directly, committing
            # on a second connection (what a sibling worker observes). It does
            # not touch app_oauth_tokens, so only the verification-time gate
            # can stop the stale grant.
            sibling_db.execute(
                "UPDATE auth_users SET account_locked = 1 WHERE id = ?",
                (test_user.id,),
            )
            locked = sibling_db.fetch_one(
                "SELECT account_locked FROM auth_users WHERE id = ?", (test_user.id,)
            )
            assert locked and int(locked["account_locked"]) == 1

            with pytest.raises(InvalidGrantError):
                flow.verify_access_token(token.access_token)
            with pytest.raises(InvalidGrantError):
                sibling.verify_access_token(token.access_token)

            # A denied verification must not touch the token row.
            assert _last_used(db, token.id) == used_before
        finally:
            sibling_db.close()

    def test_frozen_owner_denies_access(self, db, app_manager, test_user) -> None:
        """A being-deleted (frozen) owner must not verify a live access token."""
        app, secret = _app_with_secret(app_manager, test_user.id)
        flow = _flow(db)
        code = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        token = flow.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)
        assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id

        db.execute(
            "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?",
            (test_user.id,),
        )
        with pytest.raises(InvalidGrantError):
            flow.verify_access_token(token.access_token)


# --------------------------------------------------------------------------- #
# Pin: the guard must be in the committed tree, not just the worktree.
# --------------------------------------------------------------------------- #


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
    assert proc.returncode == 0, f"cannot read committed blob {commit}:{path}"
    return proc.stdout


@pytest.fixture(scope="module")
def commit_sha() -> str:
    proc = _git("rev-parse", "HEAD")
    assert proc.returncode == 0, f"cannot resolve HEAD: {proc.stderr.strip()}"
    sha = proc.stdout.strip()
    assert sha, "git rev-parse HEAD returned an empty revision"
    return sha


def _function(source: str, name: str) -> str | None:
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == name
        ):
            return ast.unparse(node)
    return None


def _evaluate_sources(flows: str) -> tuple[bool, str]:
    verify = _function(flows, "verify_access_token")
    if verify is None or "_require_code_owner_active" not in verify:
        return False, "verify_access_token never checks the owner's live state"
    hash_idx = verify.find("verify_token_hash")
    exp_idx = verify.find("is_expired")
    owner_idx = verify.find("_require_code_owner_active")
    update_idx = verify.find("last_used_at")
    if hash_idx < 0 or owner_idx < hash_idx:
        return False, "owner-state check does not follow the token hash check"
    if exp_idx >= 0 and owner_idx < exp_idx:
        return False, "owner-state check must follow the bounded expiry gate"
    if update_idx >= 0 and owner_idx > update_idx:
        return False, "owner-state check runs after the token row was touched"
    return True, "access owner-state gate present in committed tree"


def _evaluate(commit: str) -> tuple[bool, str]:
    return _evaluate_sources(_committed(commit, _FLOWS_PATH))


def test_committed_tree_access_owner_guard_present(commit_sha: str) -> None:
    ok, detail = _evaluate(commit_sha)
    assert ok, f"committed tree fails the pin: {detail}"


def _function_node(source: str, name: str):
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
        (n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == name), None
    )
    assert fn is not None, f"{name} missing from committed blob"
    return fn


def test_pin_is_falsifiable(commit_sha: str) -> None:
    """A synthetic revert of the guard must be caught by the evaluator.

    The call line is textually identical to refresh_token's, so a whole-file
    ``str.replace(..., 1)`` would revert the WRONG method. Revert only the
    committed verify_access_token source segment.
    """
    flows = _committed(commit_sha, _FLOWS_PATH)
    fn = _function_node(flows, "verify_access_token")
    segment = ast.get_source_segment(flows, fn)
    assert segment and "_require_code_owner_active" in segment
    call = '        _require_code_owner_active(self._db, token_record["user_id"])\n'
    reverted_segment = segment.replace(call, "", 1)
    assert reverted_segment != segment, (
        "owner-gate call missing from the method segment"
    )
    reverted = flows.replace(segment, reverted_segment, 1)
    assert reverted != flows, "method segment could not be replaced in committed source"
    ok, _ = _evaluate_sources(reverted)
    assert not ok, "removing verify_access_token's owner gate was not caught"
