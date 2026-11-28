"""SEC-N34: revoking an authorized app must consume its pending OAuth codes."""

from typing import Any, cast
from unittest.mock import patch
import uuid

import pytest

from src.core.applications.exceptions import (
    ApplicationNotFoundError,
    InvalidGrantError,
    TokenRevokedError,
)
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret

REDIRECT = "https://example.com/callback"
FLOW_CONFIG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}


def _make_user(auth_manager, pii_gen, tag):
    import utils.encryption as encryption

    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth_manager.register(
            username=f"n34_{tag}_{uuid.uuid4().hex[:8]}",
            email=pii_gen.email(),
            password="TestPass123!",
        )


def _setup(app_manager, user):
    app = app_manager.create_application(
        owner_id=user.id,
        name="N34 Revoke Grant App",
        redirect_uris=[REDIRECT],
    )
    client_secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    flow = OAuth2Flow(app_manager._db, FLOW_CONFIG)
    return app, client_secret, flow


def test_user_revoke_consumes_outstanding_authorization_codes(app_manager, test_user):
    app, client_secret, flow = _setup(app_manager, test_user)
    code1 = flow.create_authorization_code(
        application_id=app.id,
        user_id=test_user.id,
        redirect_uri=REDIRECT,
        scopes=["identify"],
    )
    token1 = flow.exchange_code(app.id, client_secret, cast(Any, code1.code), REDIRECT)
    # Issued before the revoke: a bearer credential for a brand-new grant.
    code2 = flow.create_authorization_code(
        application_id=app.id,
        user_id=test_user.id,
        redirect_uri=REDIRECT,
        scopes=["identify"],
    )

    assert app_manager.revoke_authorized_app(token1.id, test_user.id) is True
    row1 = app_manager._db.fetch_one(
        "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token1.id,)
    )
    assert row1["revoked"] == 1

    with pytest.raises(InvalidGrantError, match="already used"):
        flow.exchange_code(app.id, client_secret, cast(Any, code2.code), REDIRECT)

    live = app_manager._db.fetch_all(
        "SELECT id FROM app_oauth_tokens "
        "WHERE user_id = ? AND application_id = ? AND revoked = 0",
        (test_user.id, app.id),
    )
    assert live == []


def test_non_owner_revoke_cannot_consume_codes_or_token(
    app_manager, test_user, auth_manager, pii_gen
):
    other = _make_user(auth_manager, pii_gen, "other")
    app, client_secret, flow = _setup(app_manager, test_user)
    code1 = flow.create_authorization_code(
        application_id=app.id,
        user_id=test_user.id,
        redirect_uri=REDIRECT,
        scopes=["identify"],
    )
    token1 = flow.exchange_code(app.id, client_secret, cast(Any, code1.code), REDIRECT)
    code2 = flow.create_authorization_code(
        application_id=app.id,
        user_id=test_user.id,
        redirect_uri=REDIRECT,
        scopes=["identify"],
    )

    with pytest.raises(ApplicationNotFoundError):
        app_manager.revoke_authorized_app(token1.id, other.id)

    row1 = app_manager._db.fetch_one(
        "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token1.id,)
    )
    assert row1["revoked"] == 0
    # The non-owner's failed revoke must not consume the owner's codes.
    token2 = flow.exchange_code(app.id, client_secret, cast(Any, code2.code), REDIRECT)
    assert token2.id != token1.id


def test_user_revoke_invalidates_refresh_token(app_manager, test_user):
    app, client_secret, flow = _setup(app_manager, test_user)
    code = flow.create_authorization_code(
        application_id=app.id,
        user_id=test_user.id,
        redirect_uri=REDIRECT,
        scopes=["identify"],
    )
    token = flow.exchange_code(app.id, client_secret, cast(Any, code.code), REDIRECT)
    assert token.refresh_token is not None

    assert app_manager.revoke_authorized_app(token.id, test_user.id) is True

    with pytest.raises(TokenRevokedError):
        flow.refresh_token(app.id, client_secret, cast(Any, token.refresh_token))
