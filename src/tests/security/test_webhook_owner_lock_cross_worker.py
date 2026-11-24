"""An admin lock of a webhook's creator must retire the incoming webhook token.

``execute_webhook`` and ``get_webhook_by_token`` used to validate only the
token row's hash (``webhook_webhooks.token_hash``). The admin status-toggle
disable writes ``account_locked = 1`` straight into ``auth_users`` and never
touches webhook rows, so a token minted while the owner was active kept
posting on every worker after the lock. The owner's live account state has to
be re-read from the authoritative DB on every verification -- there is no
cross-worker cache to invalidate.

This test drives the real webhook manager through a second ``Database()``
handle pointed at the same database (what a sibling worker sees), so a
process-local cache trick cannot satisfy it. A committed-tree pin ratchets the
source-level fix so a stale staged copy cannot silently revert it.
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

import pytest

from src.core.database import Database
from src.core.webhooks import InvalidWebhookTokenError

pytestmark = pytest.mark.auth

_REPO_ROOT = Path(__file__).resolve().parents[3]


# --------------------------------------------------------------------------- #
# Behaviour: authoritative owner state gates the token from a sibling worker.
# --------------------------------------------------------------------------- #


def test_locked_owner_webhook_token_denied_from_sibling_worker(
    webhook_with_token,
) -> None:
    setup = webhook_with_token
    mgr = setup["webhooks"]
    owner_id = int(setup["owner"].id)
    webhook_id = setup["webhook"].id
    token = setup["token"]

    sibling_db = Database()
    original_db = mgr._db
    try:
        mgr._db = sibling_db

        # Non-vacuity: the token genuinely executes from this worker while the
        # owner is active, the webhook really belongs to that owner, and the
        # owner is genuinely unlocked. Without this the post-lock denial could
        # pass for an unrelated reason.
        before = mgr.execute_webhook(
            webhook_id=webhook_id, token=token, content="pre-lock", wait=True
        )
        assert before is not None and before.content == "pre-lock"
        row = sibling_db.fetch_one(
            "SELECT creator_id FROM webhook_webhooks WHERE id = ?", (webhook_id,)
        )
        assert row and int(row["creator_id"]) == owner_id
        owner = sibling_db.fetch_one(
            "SELECT account_locked FROM auth_users WHERE id = ?", (owner_id,)
        )
        assert owner and not owner["account_locked"]

        # A sibling worker disables the account the way the admin status-toggle
        # does: account_locked = 1, no webhook row changed.
        sibling_db.execute(
            "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (owner_id,)
        )

        with pytest.raises(InvalidWebhookTokenError):
            mgr.execute_webhook(
                webhook_id=webhook_id, token=token, content="post-lock", wait=True
            )
        with pytest.raises(InvalidWebhookTokenError):
            mgr.get_webhook_by_token(token)
    finally:
        mgr._db = original_db


# --------------------------------------------------------------------------- #
# Pin: the fix must be present in the committed tree, not just the index.
# --------------------------------------------------------------------------- #

_CRUD_PATH = "src/core/webhooks/manager/crud.py"
_EXECUTE_PATH = "src/core/webhooks/manager/execute.py"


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


def _method(source: str, class_name: str, method_name: str) -> str | None:
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            for child in node.body:
                if isinstance(child, ast.FunctionDef) and child.name == method_name:
                    return ast.unparse(child)
    return None


def _function(source: str, name: str) -> str | None:
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.unparse(node)
    return None


def _evaluate_crud(source: str) -> tuple[bool, str]:
    helper = _function(source, "verify_webhook_owner_active")
    if helper is None:
        return False, "verify_webhook_owner_active helper missing from crud.py"
    for needle in ("auth_users", "account_locked", "deletion_status", "fetch_one"):
        if needle not in helper:
            return False, f"owner-state helper does not read {needle}"
    method = _method(source, "WebhookCRUDMixin", "get_webhook_by_token")
    if method is None:
        return False, "get_webhook_by_token missing"
    if "verify_webhook_owner_active" not in method:
        return False, "get_webhook_by_token never checks the owner state"
    verify_idx = method.find("_verify_token")
    owner_idx = method.find("verify_webhook_owner_active")
    if verify_idx < 0 or owner_idx < verify_idx:
        return False, "owner-state check does not follow the token hash check"
    return True, "crud.py re-checks the owner after the hash check"


def _evaluate_execute(source: str) -> tuple[bool, str]:
    method = _method(source, "WebhookExecutionMixin", "execute_webhook")
    if method is None:
        return False, "execute_webhook missing"
    if "verify_webhook_owner_active" not in method:
        return False, "execute_webhook never checks the owner state"
    verify_idx = method.find("_verify_token")
    owner_idx = method.find("verify_webhook_owner_active")
    if verify_idx < 0 or owner_idx < verify_idx:
        return False, "owner-state check does not follow the token hash check"
    return True, "execute.py re-checks the owner after the hash check"


def test_committed_tree_webhook_owner_guard_present(commit_sha: str) -> None:
    crud_ok, crud_detail = _evaluate_crud(_committed(commit_sha, _CRUD_PATH))
    execute_ok, execute_detail = _evaluate_execute(
        _committed(commit_sha, _EXECUTE_PATH)
    )
    assert crud_ok, f"committed {_CRUD_PATH} fails the pin: {crud_detail}"
    assert execute_ok, f"committed {_EXECUTE_PATH} fails the pin: {execute_detail}"


def test_pin_is_falsifiable(commit_sha: str) -> None:
    """Synthetic reverts of each guard must be caught by the evaluator."""
    execute_src = _committed(commit_sha, _EXECUTE_PATH)
    reverted = execute_src.replace(
        '        verify_webhook_owner_active(self._db, row["creator_id"])\n',
        "",
        1,
    )
    assert reverted != execute_src, "revert fixture no longer matches committed source"
    ok, _ = _evaluate_execute(reverted)
    assert not ok, "removing the execute.py owner check was not caught"

    crud_src = _committed(commit_sha, _CRUD_PATH)
    reverted_crud = crud_src.replace(
        '        verify_webhook_owner_active(self._db, row["creator_id"])\n',
        "",
        1,
    )
    assert reverted_crud != crud_src, "crud.py revert fixture no longer matches source"
    ok, _ = _evaluate_crud(reverted_crud)
    assert not ok, "removing the crud.py owner check was not caught"
