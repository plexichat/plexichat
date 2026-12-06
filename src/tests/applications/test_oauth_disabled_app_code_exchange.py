"""OAuth grants must not survive the transition that disables the app's bot.

``disable_bot`` / ``delete_bot`` retire tokens and burn codes that exist at the
transition, but ``OAuth2Flow`` only reads ``app_applications`` and
``auth_users``. A code minted (or written by an older worker) AFTER the disable
therefore still exchanges into a brand-new grant for a disabled application --
a state-machine gap: the suspended/revoked state is enforced for bot tokens but
not on the code issuance/consent path.
"""

import json
import time
from typing import Any, cast

import pytest

from src.core.applications.exceptions import InvalidClientError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import (
    generate_authorization_code,
    generate_client_secret,
)
from src.utils.encryption import generate_snowflake_id

REDIRECT = "https://example.com/callback"
CFG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}

pytestmark = [pytest.mark.applications, pytest.mark.security]


def _setup(app_manager, auth_manager, user, tag):
    app = app_manager.create_application(
        owner_id=user.id,
        name=f"ZB75 Disabled App {tag}",
        redirect_uris=[REDIRECT],
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    bot = auth_manager.create_bot(
        owner_id=user.id,
        username=f"zb75_{tag}_{generate_snowflake_id() % 10**10}",
        display_name="ZB75 bot",
    )
    app_manager._db.execute(
        "UPDATE app_applications SET bot_id = ? WHERE id = ?", (bot.id, app.id)
    )
    return app, secret, bot, OAuth2Flow(app_manager._db, CFG)


def _inject_unused_code(db, app_id, user_id):
    """Mint a live code directly in the DB, bypassing the issuance gate.

    Isolates the exchange path: even if code creation is fixed, a row written
    by an older worker/version must not be redeemable once the backing bot is
    disabled.
    """
    code_id = generate_snowflake_id()
    full_code, code_hash = generate_authorization_code(code_id)
    now_ms = int(time.time() * 1000)
    db.execute(
        "INSERT INTO app_oauth_codes "
        "(id, application_id, user_id, code_hash, redirect_uri, scopes, "
        " expires_at, created_at, code_challenge, code_challenge_method) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL)",
        (
            code_id,
            app_id,
            user_id,
            code_hash,
            REDIRECT,
            json.dumps(["identify"]),
            now_ms + 600000,
            now_ms,
        ),
    )
    return full_code


def test_disabled_app_cannot_mint_authorization_code(
    app_manager, auth_manager, test_user
):
    app, secret, bot, flow = _setup(app_manager, auth_manager, test_user, "mint")
    assert auth_manager.disable_bot(test_user.id, bot.id) is True

    with pytest.raises(InvalidClientError):
        flow.create_authorization_code(app.id, test_user.id, REDIRECT, ["identify"])


def test_disabled_app_cannot_exchange_live_code(app_manager, auth_manager, test_user):
    app, secret, bot, flow = _setup(app_manager, auth_manager, test_user, "exchange")
    assert auth_manager.disable_bot(test_user.id, bot.id) is True

    code = _inject_unused_code(app_manager._db, app.id, test_user.id)
    with pytest.raises(InvalidClientError):
        flow.exchange_code(app.id, secret, cast(Any, code), REDIRECT)


def test_enabled_app_can_still_exchange(app_manager, auth_manager, test_user):
    app, secret, bot, flow = _setup(app_manager, auth_manager, test_user, "positive")
    code = flow.create_authorization_code(app.id, test_user.id, REDIRECT, ["identify"])
    token = flow.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)
    assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id


def test_app_without_bot_can_still_exchange(app_manager, auth_manager, test_user):
    app = app_manager.create_application(
        owner_id=test_user.id,
        name="ZB75 No-Bot App",
        redirect_uris=[REDIRECT],
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    flow = OAuth2Flow(app_manager._db, CFG)
    code = flow.create_authorization_code(app.id, test_user.id, REDIRECT, ["identify"])
    token = flow.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)
    assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id
