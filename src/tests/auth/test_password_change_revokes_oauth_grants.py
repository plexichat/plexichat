"""A password change must kill every live OAuth grant for that user.

An OAuth access/refresh token is a long-lived bearer credential minted while
the user was authenticated. ``verify_access_token`` / ``refresh_token`` only
consult the token row (hash, ``revoked``, expiry) and never re-check the
user's password or session state, so a token minted before a password change
keeps working afterwards. For a compromise-driven password change (self-service
or a reset link) that leaves the attacker a usable credential for the rest of
the token lifetime -- the same class of stale credential as an unrevoked
session, trusted device or reset link.

Behavioural regression: change the password, then prove the previously issued
token is dead at the authoritative verification/refresh layer, not merely
flagged in a cache.
"""

import time
import uuid
from typing import Any, cast

import pytest

from src.core.applications.exceptions import TokenRevokedError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret

REDIRECT = "https://client.example.test/oauth/callback"


def _flow(db: Any) -> OAuth2Flow:
    return OAuth2Flow(
        db,
        {
            "code_expiry_seconds": 600,
            "token_expiry_seconds": 604800,
            "refresh_enabled": True,
        },
    )


@pytest.mark.auth
class TestPasswordChangeRevokesOAuthGrants:
    def test_self_service_change_revokes_live_oauth_token(
        self, db, auth_manager, app_manager, test_user
    ) -> None:
        app = app_manager.create_application(
            owner_id=test_user.id,
            name="Password-change App",
            redirect_uris=[REDIRECT],
        )
        secret, secret_hash = generate_client_secret()
        app_manager._db.execute(
            "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
            (secret_hash, app.id),
        )
        flow = _flow(db)
        code = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        token = flow.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)

        # Non-vacuity: the token really is live before the password change.
        info = flow.verify_access_token(token.access_token)
        assert info["user_id"] == test_user.id
        row = db.fetch_one(
            "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token.id,)
        )
        assert row["revoked"] == 0

        assert (
            auth_manager.change_password(
                test_user.id, "TestPass123!", "Brand!NewPass2026"
            )
            is True
        )

        # A password change is a credential reset: both halves of the grant
        # must be dead at the authoritative layer.
        row = db.fetch_one(
            "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token.id,)
        )
        assert row["revoked"] == 1
        with pytest.raises(TokenRevokedError):
            flow.verify_access_token(token.access_token)
        with pytest.raises(TokenRevokedError):
            flow.refresh_token(app.id, secret, token.refresh_token)

    def test_password_reset_revokes_live_oauth_token(
        self, db, auth_manager, app_manager, test_user
    ) -> None:
        from src.core.auth.tokens import create_email_token

        app = app_manager.create_application(
            owner_id=test_user.id,
            name="Reset App",
            redirect_uris=[REDIRECT],
        )
        secret, secret_hash = generate_client_secret()
        app_manager._db.execute(
            "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
            (secret_hash, app.id),
        )
        flow = _flow(db)
        code = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        token = flow.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)
        assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id

        token_id = int(uuid.uuid4().hex[:15], 16) or 1
        raw, token_hash = create_email_token(token_id)
        now = int(time.time() * 1000)
        db.execute(
            "INSERT INTO auth_email_tokens (id, user_id, token_hash, token_type, created_at, expires_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                token_id,
                test_user.id,
                token_hash,
                "reset_password",
                now,
                now + 3_600_000,
            ),
        )
        assert auth_manager.reset_password(raw, "Brand!NewPass2026") is True

        row = db.fetch_one(
            "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token.id,)
        )
        assert row["revoked"] == 1
        with pytest.raises(TokenRevokedError):
            flow.verify_access_token(token.access_token)
