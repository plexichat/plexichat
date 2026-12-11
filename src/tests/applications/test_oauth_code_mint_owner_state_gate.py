"""OAuth authorization-code minting must not mint fresh credentials for a dead owner.

``create_authorization_code`` mints a brand-new bearer secret. ``exchange_code``
already gates redemption on the owner's LIVE account state
(``_require_code_owner_active``: ``account_locked = 1`` or a non-active
``deletion_status`` denies exchange on every worker), because an admin
lock/suspend and a deletion schedule write that state into ``auth_users``
without touching ``app_oauth_codes``. The mint itself gated only the
application's backing bot, not the code owner: a code minted for a locked or
being-deleted owner (e.g. a lock landing between the authorize-route auth
check and the mint) revived the moment a lockout lapsed or a deletion was
cancelled inside the code TTL, and exchanging it then minted a long-lived
token pair. Mirror the exchange-time owner-state gate at mint time, as the
WS-ticket mint gate does for gateway tickets.

The rejection keeps the exchange path's ``InvalidGrantError`` contract
(``"Authorization code owner is not active"``).
"""

from typing import Any, cast

import pytest

from src.core.applications.exceptions import InvalidGrantError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret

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
        name=f"CodeMintGate App {tag}",
        redirect_uris=[REDIRECT],
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    return app, secret, OAuth2Flow(app_manager._db, CFG)


def _code_count(db: Any, user_id: int) -> int:
    row = db.fetch_one(
        "SELECT COUNT(*) AS n FROM app_oauth_codes WHERE user_id = ?", (user_id,)
    )
    return int(row["n"])


def _disable(db: Any, user_id: int, sql: str) -> None:
    db.execute(sql, (user_id,))


def test_mint_rejects_locked_owner(app_manager, test_user, db):
    app, _secret, flow = _setup(app_manager, test_user, "locked")
    _disable(
        db, test_user.id, "UPDATE auth_users SET account_locked = 1 WHERE id = ?"
    )
    before = _code_count(db, test_user.id)

    with pytest.raises(InvalidGrantError, match="owner is not active"):
        flow.create_authorization_code(app.id, test_user.id, REDIRECT, ["identify"])

    assert _code_count(db, test_user.id) == before


def test_mint_rejects_frozen_owner(app_manager, test_user, db):
    app, _secret, flow = _setup(app_manager, test_user, "frozen")
    _disable(
        db,
        test_user.id,
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?",
    )
    before = _code_count(db, test_user.id)

    with pytest.raises(InvalidGrantError, match="owner is not active"):
        flow.create_authorization_code(app.id, test_user.id, REDIRECT, ["identify"])

    assert _code_count(db, test_user.id) == before


def test_mint_rejects_missing_owner(app_manager, test_user, db):
    app, _secret, flow = _setup(app_manager, test_user, "missing")

    with pytest.raises(InvalidGrantError, match="owner is not active"):
        flow.create_authorization_code(app.id, 999999999, REDIRECT, ["identify"])

    assert _code_count(db, 999999999) == 0


def test_mint_still_mints_and_exchanges_for_active_owner(app_manager, test_user, db):
    """Non-vacuity: a live owner's code mint and exchange are unaffected."""
    app, secret, flow = _setup(app_manager, test_user, "active")

    code = flow.create_authorization_code(
        app.id, test_user.id, REDIRECT, ["identify"]
    )
    assert code.code

    token = flow.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)
    assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id
