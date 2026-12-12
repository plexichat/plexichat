"""Direct token minting must not mint fresh credentials for a dead owner/app.

``OAuth2Flow._create_token`` performs the actual ``INSERT INTO
app_oauth_tokens`` behind ``exchange_code`` and ``refresh_token``. Both
public callers re-read live owner/app state before calling it, but the mint
helper itself gated only the scope ceiling: a direct call (the helper is
already exercised as an entry point by the scope-escalation tests) minted a
long-lived access/refresh pair for a locked, being-deleted, or missing
owner, or for an application whose backing bot was disabled -- a fresh
bearer secret that revived the moment the lockout lapsed or a deletion was
cancelled. Gate the helper itself, as the last line of defence, mirroring
the authorization-code mint gate.
"""

from typing import Any

import pytest

from src.core.applications.exceptions import InvalidClientError, InvalidGrantError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret
from src.utils.encryption import generate_snowflake_id

REDIRECT = "https://example.com/callback"
CFG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}

pytestmark = [pytest.mark.applications, pytest.mark.security]


def _setup(app_manager, user, tag):
    app = app_manager.create_application(
        owner_id=user.id,
        name=f"TokenMintGate App {tag}",
        redirect_uris=[REDIRECT],
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    return app, OAuth2Flow(app_manager._db, CFG)


def _token_count(db: Any, user_id: int) -> int:
    row = db.fetch_one(
        "SELECT COUNT(*) AS n FROM app_oauth_tokens WHERE user_id = ?", (user_id,)
    )
    return int(row["n"])


def test_direct_mint_rejects_locked_owner(app_manager, test_user, db):
    app, flow = _setup(app_manager, test_user, "locked")
    db.execute(
        "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (test_user.id,)
    )
    before = _token_count(db, test_user.id)

    with pytest.raises(InvalidGrantError, match="owner is not active"):
        flow._create_token(app.id, test_user.id, ["identify"])

    assert _token_count(db, test_user.id) == before


def test_direct_mint_rejects_frozen_owner(app_manager, test_user, db):
    app, flow = _setup(app_manager, test_user, "frozen")
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?",
        (test_user.id,),
    )
    before = _token_count(db, test_user.id)

    with pytest.raises(InvalidGrantError, match="owner is not active"):
        flow._create_token(app.id, test_user.id, ["identify"])

    assert _token_count(db, test_user.id) == before


def test_direct_mint_rejects_missing_owner(app_manager, test_user, db):
    app, flow = _setup(app_manager, test_user, "missing")

    with pytest.raises(InvalidGrantError, match="owner is not active"):
        flow._create_token(app.id, 999999999, ["identify"])

    assert _token_count(db, 999999999) == 0


def test_direct_mint_rejects_disabled_backing_bot(
    app_manager, auth_manager, test_user
):
    app, flow = _setup(app_manager, test_user, "disabled-bot")
    bot = auth_manager.create_bot(
        owner_id=test_user.id,
        username=f"tokmint_{generate_snowflake_id() % 10**10}",
        display_name="TokenMintGate bot",
    )
    app_manager._db.execute(
        "UPDATE app_applications SET bot_id = ? WHERE id = ?", (bot.id, app.id)
    )
    assert auth_manager.disable_bot(test_user.id, bot.id) is True
    before = _token_count(app_manager._db, test_user.id)

    with pytest.raises(InvalidClientError):
        flow._create_token(app.id, test_user.id, ["identify"])

    assert _token_count(app_manager._db, test_user.id) == before


def test_direct_mint_still_mints_for_active_owner(app_manager, test_user, db):
    """Non-vacuity: a live owner's direct mint and verification are unaffected."""
    app, flow = _setup(app_manager, test_user, "active")

    token = flow._create_token(app.id, test_user.id, ["identify"])
    assert token.access_token
    assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id
