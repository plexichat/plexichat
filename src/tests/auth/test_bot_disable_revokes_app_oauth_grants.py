"""A disabled bot must retire its application's OAuth grants."""

from typing import Any, cast
import uuid

import pytest

from src.core.auth.exceptions import PermissionDeniedError
from src.core.applications.exceptions import InvalidGrantError, TokenRevokedError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret

REDIRECT = "https://example.com/callback"
CFG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}


def _make_user(auth_manager, pii_gen, tag):
    import utils.encryption as encryption
    from unittest.mock import patch

    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth_manager.register(
            username=f"z7_{tag}_{uuid.uuid4().hex[:8]}",
            email=pii_gen.email(),
            password="TestPass123!",
        )


def _setup(app_manager, auth_manager, user, tag):
    app = app_manager.create_application(
        owner_id=user.id,
        name=f"Z7 Bot Grant App {tag}",
        redirect_uris=[REDIRECT],
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    bot = auth_manager.create_bot(
        owner_id=user.id,
        username=f"z7_{uuid.uuid4().hex[:10]}",
        display_name="Z7 bot",
    )
    app_manager._db.execute(
        "UPDATE app_applications SET bot_id = ? WHERE id = ?", (bot.id, app.id)
    )
    return app, secret, bot, OAuth2Flow(app_manager._db, CFG)


def test_bot_disable_revokes_oauth_grants_and_codes(
    app_manager, auth_manager, test_user
):
    app, secret, bot, flow = _setup(app_manager, auth_manager, test_user, "live")
    code1 = flow.create_authorization_code(
        application_id=app.id,
        user_id=test_user.id,
        redirect_uri=REDIRECT,
        scopes=["identify"],
    )
    token = flow.exchange_code(app.id, secret, cast(Any, code1.code), REDIRECT)
    # Pre-issued before the disable: a bearer credential for a brand-new grant.
    code2 = flow.create_authorization_code(
        application_id=app.id,
        user_id=test_user.id,
        redirect_uri=REDIRECT,
        scopes=["identify"],
    )
    assert token.refresh_token is not None
    # Non-vacuity: the grant is genuinely usable before the disable.
    assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id

    assert auth_manager.disable_bot(test_user.id, bot.id) is True

    row = app_manager._db.fetch_one(
        "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token.id,)
    )
    assert row["revoked"] == 1
    used = app_manager._db.fetch_one(
        "SELECT used FROM app_oauth_codes WHERE id = ?", (code2.id,)
    )
    assert used["used"] == 1

    with pytest.raises(TokenRevokedError):
        flow.verify_access_token(token.access_token)
    with pytest.raises(TokenRevokedError):
        flow.refresh_token(app.id, secret, cast(Any, token.refresh_token))
    with pytest.raises(InvalidGrantError, match="already used"):
        flow.exchange_code(app.id, secret, cast(Any, code2.code), REDIRECT)


def test_non_owner_bot_disable_denied_leaves_grants(
    app_manager, auth_manager, test_user, pii_gen
):
    other = _make_user(auth_manager, pii_gen, "other")
    app, secret, bot, flow = _setup(app_manager, auth_manager, test_user, "deny")
    code = flow.create_authorization_code(
        application_id=app.id,
        user_id=test_user.id,
        redirect_uri=REDIRECT,
        scopes=["identify"],
    )
    token = flow.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)

    with pytest.raises(PermissionDeniedError):
        auth_manager.disable_bot(other.id, bot.id)

    row = app_manager._db.fetch_one(
        "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token.id,)
    )
    assert row["revoked"] == 0
    assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id


def test_bot_disable_without_application_succeeds(auth_manager, test_user):
    bot = auth_manager.create_bot(
        owner_id=test_user.id,
        username=f"z7_{uuid.uuid4().hex[:10]}",
        display_name="Z7 bot no app",
    )
    assert auth_manager.disable_bot(test_user.id, bot.id) is True
