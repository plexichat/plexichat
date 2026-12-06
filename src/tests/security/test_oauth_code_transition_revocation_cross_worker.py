"""OAuth authorization codes are a credential the transition side forgot.

The prior waves hardened the *validation* side for sessions, bot tokens, API
tokens, incoming webhook tokens, gateway tickets and OAuth **grants**, and the
transition side now revokes grants on password change/reset and on account
lock/ban.  An OAuth **authorization code** is the bearer credential that mints
those grants.  It is single-use and short-lived, but a code issued before a
password change or a ban can still be redeemed afterwards:

* password change/reset revokes ``app_oauth_tokens`` but not
  ``app_oauth_codes`` -- the stale code mints a brand-new grant that never sees
  the revoke;
* the admin status-toggle disable writes ``account_locked = 1`` straight into
  ``auth_users`` and neither revokes codes nor is consulted by
  ``OAuth2Flow.exchange_code``, which validates only the code row (hash, used,
  expiry, redirect, PKCE).

That is a double gap: the code has **no** owner-state check at validation and
**no** revoke on any transition.  The tests below commit the transition through
a distinct ``Database`` handle (what a sibling worker sees), so neither an
in-process cache trick nor an uncommitted local transaction can satisfy them.
A committed-tree pin ratchets the source-level fix so a stale staged copy
cannot silently revert it.
"""

from __future__ import annotations

import ast
import re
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


def _flow(db: Any) -> OAuth2Flow:
    return OAuth2Flow(db, _CONFIG)


def _app_with_secret(app_manager: Any, owner_id: int, name: str) -> tuple[Any, str]:
    app = app_manager.create_application(
        owner_id=owner_id, name=name, redirect_uris=[REDIRECT]
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    return app, secret


class TestOAuthCodeTransitionRevocation:
    def test_status_toggle_lock_denies_code_from_sibling_worker(
        self, db, auth_manager, app_manager, test_user
    ) -> None:
        """Owner-state gate at exchange: a sibling-worker disable must deny."""
        from src.core.database import Database

        app, secret = _app_with_secret(app_manager, test_user.id, "Code-gate App")
        flow = _flow(db)

        # Non-vacuity: a code genuinely redeems while the owner is active.
        warm_code = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        warm = flow.exchange_code(app.id, secret, cast(Any, warm_code.code), REDIRECT)
        assert warm.access_token
        assert (
            len(
                db.fetch_all(
                    "SELECT id FROM app_oauth_tokens WHERE user_id = ?", (test_user.id,)
                )
            )
            == 1
        )

        # A code issued before the disable stays unused until after it.
        stale = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        row = db.fetch_one("SELECT used FROM app_oauth_codes WHERE id = ?", (stale.id,))
        assert row and row["used"] == 0

        # The admin status-toggle writes account_locked = 1 straight into
        # auth_users through a second connection, committing it so the primary
        # flow only observes it via a fresh authoritative DB read.
        sibling_db = Database()
        try:
            sibling = _flow(sibling_db)
            assert (
                sibling.verify_access_token(warm.access_token)["user_id"]
                == test_user.id
            )
            sibling_db.execute(
                "UPDATE auth_users SET account_locked = 1 WHERE id = ?",
                (test_user.id,),
            )
            locked = sibling_db.fetch_one(
                "SELECT account_locked FROM auth_users WHERE id = ?", (test_user.id,)
            )
            assert locked and int(locked["account_locked"]) == 1

            # The unspent code must fail closed on both handles: a ban cannot be
            # laundered into a fresh grant through a pre-issued code.
            with pytest.raises(InvalidGrantError):
                flow.exchange_code(app.id, secret, cast(Any, stale.code), REDIRECT)
            with pytest.raises(InvalidGrantError):
                sibling.exchange_code(app.id, secret, cast(Any, stale.code), REDIRECT)

            # No new grant was minted from the stale code.
            assert (
                len(
                    db.fetch_all(
                        "SELECT id FROM app_oauth_tokens WHERE user_id = ?",
                        (test_user.id,),
                    )
                )
                == 1
            )
        finally:
            sibling_db.close()

    def test_password_change_revokes_outstanding_code(
        self, db, auth_manager, app_manager, test_user
    ) -> None:
        """Revoke on transition: rotation must consume every unused code."""
        app, secret = _app_with_secret(app_manager, test_user.id, "Code-rotate App")
        flow = _flow(db)

        # Non-vacuity: code redemption works before the credential rotation.
        warm_code = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        assert flow.exchange_code(
            app.id, secret, cast(Any, warm_code.code), REDIRECT
        ).access_token

        stale = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        assert (
            db.fetch_one("SELECT used FROM app_oauth_codes WHERE id = ?", (stale.id,))[
                "used"
            ]
            == 0
        )

        assert (
            auth_manager.change_password(
                test_user.id, "TestPass123!", "Brand!NewPass2026"
            )
            is True
        )

        # The password change is a credential transition: every outstanding
        # authorization code must be consumed, not just the minted grants.
        row = db.fetch_one("SELECT used FROM app_oauth_codes WHERE id = ?", (stale.id,))
        assert row and int(row["used"]) == 1, "password change left a live code"
        with pytest.raises(InvalidGrantError):
            flow.exchange_code(app.id, secret, cast(Any, stale.code), REDIRECT)


# --------------------------------------------------------------------------- #
# Pin: the fix must be present in the committed tree, not just the index.
# --------------------------------------------------------------------------- #

_FLOWS_PATH = "src/core/applications/oauth/flows.py"
_PASSWORD_PATH = "src/core/auth/managers/password.py"
_USERS_PATH = "src/core/admin/users.py"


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


def _evaluate_sources(flows: str, password: str, users: str) -> tuple[bool, str]:
    helper = _function(flows, "_require_code_owner_active")
    if helper is None:
        return False, "exchange owner-state helper missing from flows.py"
    for needle in ("auth_users", "account_locked", "deletion_status", "fetch_one"):
        if needle not in helper:
            return False, f"owner-state helper does not read {needle}"
    exchange = _function(flows, "exchange_code")
    if exchange is None or exchange.count("_require_code_owner_active") < 2:
        return False, (
            "exchange_code must re-check the code owner's live state both "
            "before consumption and under the held transaction"
        )
    verify_idx = exchange.find("verify_token_hash")
    owner_idx = exchange.find("_require_code_owner_active")
    if verify_idx < 0 or owner_idx < verify_idx:
        return False, "owner-state check does not follow the code hash check"

    revoke = _function(password, "_revoke_oauth_codes")
    if revoke is None or "app_oauth_codes" not in revoke:
        return False, "password.py lacks the app_oauth_codes revoke helper"
    for name in ("change_password", "reset_password"):
        method = _function(password, name)
        if method is None or "_revoke_oauth_codes" not in method:
            return False, f"{name} does not revoke outstanding codes"
    lock = _function(users, "lock_user")
    if (
        lock is None
        or "UPDATE app_oauth_codes SET used = 1 WHERE user_id = ?" not in lock
    ):
        return False, "lock_user does not revoke outstanding codes"
    return True, "all three transition/validation guards present"


def _evaluate(commit: str) -> tuple[bool, str]:
    return _evaluate_sources(
        _committed(commit, _FLOWS_PATH),
        _committed(commit, _PASSWORD_PATH),
        _committed(commit, _USERS_PATH),
    )


def test_committed_tree_oauth_code_guards_present(commit_sha: str) -> None:
    ok, detail = _evaluate(commit_sha)
    assert ok, f"committed tree fails the pin: {detail}"


def test_pin_is_falsifiable(commit_sha: str) -> None:
    """Synthetic reverts of each guard must be caught by the evaluator."""
    flows = _committed(commit_sha, _FLOWS_PATH)
    password = _committed(commit_sha, _PASSWORD_PATH)
    users = _committed(commit_sha, _USERS_PATH)

    reverted_flows = re.sub(
        r'(?m)^[ \t]*_require_code_owner_active\(self\._db, code_record\["user_id"\]\)\n',
        "",
        flows,
    )
    assert reverted_flows != flows, "owner-gate revert fixture no longer matches source"
    ok, _ = _evaluate_sources(reverted_flows, password, users)
    assert not ok, "removing exchange_code's owner gate was not caught"

    reverted_password = password.replace(
        "        self._revoke_oauth_codes(user_id)\n", "", 1
    )
    assert reverted_password != password, (
        "password revoke revert fixture no longer matches"
    )
    ok, _ = _evaluate_sources(flows, reverted_password, users)
    assert not ok, "removing the password revoke call was not caught"

    reverted_users = users.replace(
        '        "UPDATE app_oauth_codes SET used = 1 WHERE user_id = ? AND used = 0",\n',
        "",
        1,
    )
    assert reverted_users != users, (
        "lock revoke revert fixture no longer matches source"
    )
    ok, _ = _evaluate_sources(flows, password, reverted_users)
    assert not ok, "removing lock_user's code revoke was not caught"
