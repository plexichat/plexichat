"""A locked/disabled account must not keep a usable OAuth bearer credential.

``src.core.admin.users.lock_user`` is the ban/suspend primitive behind
``POST /admin/security/lock-user``. It sets ``account_locked = 1`` and revokes
the target's auth sessions, but it never touches ``app_oauth_tokens``. OAuth
access/refresh tokens are long-lived bearer credentials: ``verify_access_token``
and ``refresh_token`` validate only the token row (hash, ``revoked``, expiry)
and never re-check the user's account state. A grant minted before the lock
therefore keeps working on EVERY worker for the rest of its lifetime, even
though the account was disabled to revoke exactly that access.

This is a different revocation trigger from password change/reset: the peer
fix covers the credential-rotation paths, not the account-disable path. The
test drives the real admin lock helper and verifies the token at the
authoritative layer from a second, independent verifier connected to the same
DB -- i.e. what a sibling worker would see -- so a process-local cache trick
cannot satisfy it.
"""

from __future__ import annotations

from typing import Any, cast

import pytest

from src.core.applications.exceptions import TokenRevokedError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret

REDIRECT = "https://client.example.test/oauth/callback"
_CONFIG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}


def _flow(db: Any) -> OAuth2Flow:
    return OAuth2Flow(db, _CONFIG)


@pytest.mark.auth
class TestAccountLockRevokesOAuthGrants:
    def test_lock_disables_account_but_oauth_grant_stays_live_cross_worker(
        self, db, auth_manager, app_manager, test_user
    ) -> None:
        from src.core.admin.users import lock_user
        from src.core.database import Database

        # --- Mint a real OAuth grant for the target user. ---
        app = app_manager.create_application(
            owner_id=test_user.id,
            name="Lock-revocation App",
            redirect_uris=[REDIRECT],
        )
        secret, secret_hash = generate_client_secret()
        app_manager._db.execute(
            "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
            (secret_hash, app.id),
        )
        issuer = _flow(db)
        code = issuer.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        token = issuer.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)

        # A sibling worker has its own DB handle (its own process-local state)
        # pointed at the same shared database.
        sibling_db = Database()
        try:
            sibling_flow = _flow(sibling_db)

            # Non-vacuity: the grant is genuinely live everywhere BEFORE the
            # account is disabled, including from the sibling worker's view.
            assert (
                issuer.verify_access_token(token.access_token)["user_id"]
                == test_user.id
            )
            assert (
                sibling_flow.verify_access_token(token.access_token)["user_id"]
                == test_user.id
            )
            row = db.fetch_one(
                "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token.id,)
            )
            assert row["revoked"] == 0

            # --- Admin bans/suspends the account. ---
            assert lock_user(db, test_user.id, 3600, auth_manager) is True
            locked = db.fetch_one(
                "SELECT account_locked FROM auth_users WHERE id = ?", (test_user.id,)
            )
            assert locked["account_locked"] == 1, (
                "test must actually disable the account"
            )

            # The disable is a revocation: no usable bearer credential may
            # survive it on any worker. The authoritative token row itself must
            # be consumed, not merely a local cache verdict dropped.
            row = db.fetch_one(
                "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token.id,)
            )
            assert row["revoked"] == 1, "disabled account retained a live OAuth grant"
            with pytest.raises(TokenRevokedError):
                issuer.verify_access_token(token.access_token)
            with pytest.raises(TokenRevokedError):
                sibling_flow.verify_access_token(token.access_token)
            with pytest.raises(TokenRevokedError):
                sibling_flow.refresh_token(app.id, secret, token.refresh_token)
        finally:
            sibling_db.close()
