"""SEC-226: session refresh must re-check the owner's live account state.

A refresh is a credential-minting mutation: it rotates the bearer and pushes
``expires_at`` forward with a fresh TTL. Every other derived-credential path
gates on the owner's LIVE state read from ``auth_users`` on every use -- the
WS-ticket verifier (``account_locked`` + deletion state), the bot-token
verifier, and OAuth ``refresh_token`` (``_require_code_owner_active``). Session
refresh checked only the session row (revoked / idle expiry / absolute clock)
and the presented IP/UA binding, so a session left unrevoked by a failed-login
lockout or an unrevoking status toggle kept minting fresh credentials for a
suspended / being-deleted account. The HTTP route compounded it by issuing a
new HttpOnly cookie from the refreshed verdict without checking the verdict's
``account_locked`` / ``deletion_status`` (``get_current_user`` rejects both).

The behavioural tests assert scalar state only: the manager's return value and
the exact stored token hash / revoked / expiry tuple before and after a
refresh attempt committed by a sibling connection (cross-worker, not an
in-process cache). The committed-tree pin keeps both halves of the fix from
being lost to a stale whole-file stage.
"""

from __future__ import annotations

import ast
import subprocess
import uuid
from pathlib import Path
from unittest.mock import patch

import pytest

from src.core.database import Database
from src.core.auth.managers.base import AuthManager
from src.utils import encryption

pytestmark = pytest.mark.auth

_REPO_ROOT = Path(__file__).resolve().parents[3]


def _register(auth, pii_gen, tag):
    username = f"sec226_{tag}_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )


def _login(auth, username):
    with patch.object(encryption, "verify_password", return_value=True):
        return auth.login(username, "TestPass123!")


def _sid(token):
    return int(token.split(".", 1)[0])


def _session_state(db, sid):
    row = db.fetch_one(
        "SELECT token_hash, revoked, expires_at FROM auth_sessions WHERE id = ?",
        (sid,),
    )
    assert row is not None
    return (row["token_hash"], int(row["revoked"]), int(row["expires_at"]))


class TestSessionRefreshOwnerState:
    def test_live_owner_refresh_succeeds(self, db, auth_manager, pii_gen):
        """Non-vacuity: an active owner's refresh still rotates the bearer."""
        user = _register(auth_manager, pii_gen, "live")
        login = _login(auth_manager, user.username)
        refreshed = auth_manager.refresh_session(login.token)
        assert isinstance(refreshed, str)
        assert refreshed != login.token
        # The row now carries the NEW secret, proven by a second rotation.
        assert auth_manager.refresh_session(refreshed) is not None

    def test_locked_owner_cannot_refresh(self, db, auth_manager, pii_gen):
        """A committed lock with an unrevoked session must deny rotation."""
        user = _register(auth_manager, pii_gen, "locked")
        warm = _login(auth_manager, user.username)
        # Burn one refresh while the owner is live to prove the path works.
        assert auth_manager.refresh_session(warm.token) is not None
        stale = _login(auth_manager, user.username)
        sid = _sid(stale.token)
        before = _session_state(db, sid)

        sibling = Database()
        try:
            sibling.execute(
                "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (user.id,)
            )
            locked = sibling.fetch_one(
                "SELECT account_locked FROM auth_users WHERE id = ?", (user.id,)
            )
            assert locked and int(locked["account_locked"]) == 1

            # Neither this worker nor a sibling with the same stale bearer may
            # mint a fresh credential for the disabled owner.
            assert auth_manager.refresh_session(stale.token) is None
            assert AuthManager(db).refresh_session(stale.token) is None
        finally:
            sibling.close()

        # Rejected BEFORE the consume: no token hash change, no TTL extension,
        # no revoke. The credential is not wasted on a legitimate re-enable.
        assert _session_state(db, sid) == before

    def test_frozen_and_unknown_owner_state_deny_refresh(
        self, db, auth_manager, pii_gen
    ):
        """Fail closed on any non-active deletion state, not just 'frozen'."""
        for state in ("frozen", "unknown-state"):
            user = _register(auth_manager, pii_gen, state.replace("-", "_"))
            login = _login(auth_manager, user.username)
            sid = _sid(login.token)
            before = _session_state(db, sid)

            sibling = Database()
            try:
                sibling.execute(
                    "UPDATE auth_users SET deletion_status = ? WHERE id = ?",
                    (state, user.id),
                )
                assert auth_manager.refresh_session(login.token) is None
            finally:
                sibling.close()
            assert _session_state(db, sid) == before


class TestRefreshRouteOwnerState:
    def test_route_denies_locked_owner_and_issues_no_cookie(
        self, db, test_client, pii_gen
    ):
        """The route must not hand out a fresh cookie for a suspended owner."""
        username = f"sec226_route_{uuid.uuid4().hex[:8]}"
        with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
            reg = test_client.post(
                "/api/v1/auth/register",
                json={
                    "username": username,
                    "email": f"{username}@example.com",
                    "password": "TestPass123!",
                },
            )
        assert reg.status_code == 200, reg.text
        uid = reg.json()["user"]["id"]

        with patch.object(encryption, "verify_password", return_value=True):
            login = test_client.post(
                "/api/v1/auth/login",
                json={"username": username, "password": "TestPass123!"},
            )
        assert login.status_code == 200, login.text

        # Active owner still refreshes (non-vacuity at the route layer).
        warm = test_client.post(
            "/api/v1/auth/refresh",
            headers={"X-Plexichat-Request": "1", "Sec-Fetch-Site": "same-origin"},
        )
        assert warm.status_code == 200, warm.text

        db.execute("UPDATE auth_users SET account_locked = 1 WHERE id = ?", (uid,))
        denied = test_client.post(
            "/api/v1/auth/refresh",
            headers={"X-Plexichat-Request": "1", "Sec-Fetch-Site": "same-origin"},
        )
        assert denied.status_code == 401, denied.text
        assert denied.headers.get("set-cookie") is None


# --------------------------------------------------------------------------- #
# Committed-tree pins (a stale staged whole-file copy must not reopen the gap).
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


def test_committed_tree_owner_gate_present(commit_sha: str) -> None:
    manager = _committed(commit_sha, "src/core/auth/managers/session/lifecycle.py")
    refresh = _function(manager, "refresh_session")
    assert refresh is not None
    assert "auth_users" in refresh, "refresh_session does not read the owner row"
    assert "account_locked" in refresh, "refresh_session has no lock gate"
    assert "deletion_status" in refresh, "refresh_session has no deletion-state gate"
    consume = refresh.find("refresh_replay_guard.consume")
    owner = refresh.find("account_locked")
    assert consume > owner > 0, "owner gate must run before the token consume"

    route = _committed(commit_sha, "src/api/routes/auth/sessions.py")
    refresh_route = _function(route, "refresh_session")
    assert refresh_route is not None
    assert "token_info.account_locked" in refresh_route
    assert "token_info.deletion_status" in refresh_route
    cookie = refresh_route.find("_set_cookie(")
    gate = refresh_route.find("token_info.account_locked")
    assert cookie > gate > 0, "route must gate the verdict before re-issuing the cookie"
