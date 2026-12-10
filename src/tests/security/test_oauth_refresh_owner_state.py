"""OAuth refresh tokens must re-check the owner's live account state.

``exchange_code`` gates an authorization code through
``_require_code_owner_active`` before consuming it.  A **refresh token** is the
long-lived credential that mints *brand-new* grants, yet ``refresh_token`` had
no such gate: the admin status-toggle disable writes ``account_locked = 1``
straight into ``auth_users`` without revoking ``app_oauth_tokens``, so an
outstanding refresh token could be exchanged into a fresh grant for a disabled
(or being-deleted) account on any worker.  The sibling-worker test commits the
disable through a distinct ``Database`` handle so an in-process cache trick
cannot satisfy it, and a committed-tree pin ratchets the source fix in.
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
        owner_id=owner_id, name="Refresh-gate App", redirect_uris=[REDIRECT]
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    return app, secret


def _token_count(db: Any, user_id: int) -> int:
    row = db.fetch_one(
        "SELECT COUNT(*) AS n FROM app_oauth_tokens WHERE user_id = ?", (user_id,)
    )
    return int(row["n"])


class TestRefreshOwnerState:
    def test_status_toggle_lock_denies_refresh_from_sibling_worker(
        self, db, app_manager, test_user
    ) -> None:
        """A committed cross-worker disable must deny a pre-issued refresh token."""
        from src.core.database import Database

        app, secret = _app_with_secret(app_manager, test_user.id)
        flow = _flow(db)

        first = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        token = flow.exchange_code(app.id, secret, cast(Any, first.code), REDIRECT)
        assert token.refresh_token

        # Non-vacuity: refresh works while the owner is live.
        warm = flow.refresh_token(app.id, secret, token.refresh_token)
        assert warm.access_token

        # A second, still-unspent refresh credential is the stale one.
        second = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        stale = flow.exchange_code(app.id, secret, cast(Any, second.code), REDIRECT)
        rec = db.fetch_one(
            "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (stale.id,)
        )
        assert rec and int(rec["revoked"]) == 0
        before = _token_count(db, test_user.id)

        sibling_db = Database()
        try:
            sibling = _flow(sibling_db)
            assert (
                sibling.verify_access_token(warm.access_token)["user_id"]
                == test_user.id
            )
            # Admin status-toggle writes account_locked=1 directly, committing
            # on a second connection (what a sibling worker observes).
            sibling_db.execute(
                "UPDATE auth_users SET account_locked = 1 WHERE id = ?",
                (test_user.id,),
            )
            locked = sibling_db.fetch_one(
                "SELECT account_locked FROM auth_users WHERE id = ?", (test_user.id,)
            )
            assert locked and int(locked["account_locked"]) == 1

            with pytest.raises(InvalidGrantError):
                flow.refresh_token(app.id, secret, stale.refresh_token)
            with pytest.raises(InvalidGrantError):
                sibling.refresh_token(app.id, secret, stale.refresh_token)

            # No new grant was minted for the disabled owner.
            assert _token_count(db, test_user.id) == before
            # Rejected BEFORE the consume, so the credential is not wasted.
            rec = db.fetch_one(
                "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (stale.id,)
            )
            assert rec and int(rec["revoked"]) == 0
        finally:
            sibling_db.close()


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
    refresh = _function(flows, "refresh_token")
    if refresh is None or "_require_code_owner_active" not in refresh:
        return False, "refresh_token never checks the owner's live state"
    verify_idx = refresh.find("verify_token_hash")
    owner_idx = refresh.find("_require_code_owner_active")
    consume_idx = refresh.find("SET revoked = 1")
    if verify_idx < 0 or owner_idx < verify_idx:
        return False, "owner-state check does not follow the refresh hash check"
    if consume_idx >= 0 and owner_idx > consume_idx:
        return False, "owner-state check runs after the token was consumed"
    return True, "refresh owner-state gate present in committed tree"


def _evaluate(commit: str) -> tuple[bool, str]:
    return _evaluate_sources(_committed(commit, _FLOWS_PATH))


def test_committed_tree_refresh_owner_guard_present(commit_sha: str) -> None:
    ok, detail = _evaluate(commit_sha)
    assert ok, f"committed tree fails the pin: {detail}"


def test_pin_is_falsifiable(commit_sha: str) -> None:
    """A synthetic revert of the guard must be caught by the evaluator."""
    flows = _committed(commit_sha, _FLOWS_PATH)
    # ``refresh_token`` guards more than one exit path (the 8-space
    # pre-consume check and the 12-space re-check under the held transaction),
    # so a synthetic revert has to drop every copy at any indentation:
    # stripping only the first left the evaluator satisfied.
    needle = '_require_code_owner_active(self._db, token_record["user_id"])'
    reverted = "".join(
        line for line in flows.splitlines(keepends=True) if needle not in line
    )
    assert reverted != flows, "owner-gate revert fixture no longer matches source"
    ok, _ = _evaluate_sources(reverted)
    assert not ok, "removing refresh_token's owner gate was not caught"
