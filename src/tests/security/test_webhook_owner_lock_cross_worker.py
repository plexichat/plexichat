"""An admin lock of a webhook's creator must retire the incoming webhook token.

``execute_webhook`` and ``get_webhook_by_token`` used to validate only the
token row's hash (``webhook_webhooks.token_hash``). The admin status-toggle
disable writes ``account_locked = 1`` straight into ``auth_users`` and never
touches webhook rows, so a token minted while the owner was active kept
posting on every worker after the lock. The owner's live account state has to
be re-read from the authoritative DB on every verification -- there is no
cross-worker cache to invalidate.

This test commits the lock through a distinct ``sqlite3`` connection to the
same database file (what a sibling worker sees), so an in-process cache or an
uncommitted local transaction cannot satisfy it. A committed-tree pin ratchets
the source-level fix so a stale staged copy cannot silently revert it.
"""

from __future__ import annotations

import ast
import sqlite3
import subprocess
from pathlib import Path

import pytest

from src.core.webhooks import InvalidWebhookTokenError

pytestmark = pytest.mark.auth

_REPO_ROOT = Path(__file__).resolve().parents[3]


# --------------------------------------------------------------------------- #
# Behaviour: authoritative owner state gates the token from a sibling worker.
# --------------------------------------------------------------------------- #


def _message_count(db_path: str, webhook_id: int) -> int:
    """Count webhook messages through an independent DB connection."""
    conn = sqlite3.connect(db_path)
    try:
        return int(
            conn.execute(
                "SELECT COUNT(*) FROM msg_messages WHERE webhook_id = ?",
                (webhook_id,),
            ).fetchone()[0]
        )
    finally:
        conn.close()


def test_locked_owner_webhook_token_denied_from_sibling_worker(
    webhook_with_token, messaging_manager
) -> None:
    setup = webhook_with_token
    mgr = setup["webhooks"]
    # The shared webhook_manager fixture leaves messaging unwired; wire a real
    # manager so the warm execution really persists a msg_messages row and the
    # post-lock denial can be proven to have reached no send at all.
    mgr._messaging = messaging_manager
    owner_id = int(setup["owner"].id)
    webhook_id = setup["webhook"].id
    token = setup["token"]
    db_path = mgr._db.config["path"]

    # Non-vacuity: the token genuinely executes through the manager's own DB
    # handle while the owner is active, and really persists a message. Without
    # this the post-lock denial could pass for an unrelated reason.
    before = mgr.execute_webhook(
        webhook_id=webhook_id, token=token, content="pre-lock", wait=True
    )
    assert before is not None and before.content == "pre-lock"
    pre_messages = _message_count(db_path, int(webhook_id))
    assert pre_messages >= 1, "warm verdict must really persist a message"

    # A sibling worker reads authoritative state through its OWN connection to
    # the same database file, and commits the lock there. The manager keeps its
    # original DB handle; no in-process state swap can make this test pass.
    sibling = sqlite3.connect(db_path)
    sibling.row_factory = sqlite3.Row
    try:
        row = sibling.execute(
            "SELECT creator_id FROM webhook_webhooks WHERE id = ?", (webhook_id,)
        ).fetchone()
        assert row and int(row["creator_id"]) == owner_id
        owner = sibling.execute(
            "SELECT account_locked FROM auth_users WHERE id = ?", (owner_id,)
        ).fetchone()
        assert owner and not owner["account_locked"]

        # The admin status-toggle writes account_locked = 1 straight into
        # auth_users and never touches webhook rows. Commit it through the
        # second connection so the manager only sees it via a fresh DB read.
        sibling.execute(
            "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (owner_id,)
        )
        sibling.commit()
        locked = sibling.execute(
            "SELECT account_locked FROM auth_users WHERE id = ?", (owner_id,)
        ).fetchone()
        assert locked and int(locked["account_locked"]) == 1
    finally:
        sibling.close()

    with pytest.raises(InvalidWebhookTokenError):
        mgr.execute_webhook(
            webhook_id=webhook_id, token=token, content="post-lock", wait=True
        )
    with pytest.raises(InvalidWebhookTokenError):
        mgr.get_webhook_by_token(token)

    # The rejected token must never reach messaging.send_message: no new row.
    assert _message_count(db_path, int(webhook_id)) == pre_messages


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
