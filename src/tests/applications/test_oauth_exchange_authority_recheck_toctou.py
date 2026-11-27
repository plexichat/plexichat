"""OAuth consent-code exchange must re-derive authority under the grant txn.

OAuth2Flow.exchange_code computed _require_app_backing_bot_active and
_require_code_owner_active BEFORE begin_transaction(), then consumed the code
and minted a fresh grant inside that transaction. A disable/lock committed in
the check->write gap left the pre-lock verdict stale, yet a brand-new OAuth
grant was issued to a dead app or a frozen owner. The verdicts must be
re-derived under the held transaction.
"""

from typing import Any, cast

import pytest

import src.core.applications.oauth.flows as flows_mod
from src.core.applications.exceptions import InvalidClientError, InvalidGrantError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret
from src.utils.encryption import generate_snowflake_id

pytestmark = [pytest.mark.applications, pytest.mark.security, pytest.mark.unit]

REDIRECT = "https://example.com/callback"
CFG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}


def _setup(app_manager, auth_manager, user):
    app = app_manager.create_application(
        owner_id=user.id,
        name=f"ZB288 exchange gate {generate_snowflake_id() % 10**10}",
        redirect_uris=[REDIRECT],
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    bot = auth_manager.create_bot(
        owner_id=user.id,
        username=f"zb288_{generate_snowflake_id() % 10**10}",
        display_name="ZB288 bot",
    )
    app_manager._db.execute(
        "UPDATE app_applications SET bot_id = ? WHERE id = ?", (bot.id, app.id)
    )
    flow = OAuth2Flow(app_manager._db, CFG)
    code = flow.create_authorization_code(app.id, user.id, REDIRECT, ["identify"])
    return app, secret, bot, flow, code


def test_app_disabled_in_check_write_gap_denies_exchange(
    app_manager, auth_manager, test_user
):
    app, secret, bot, flow, code = _setup(app_manager, auth_manager, test_user)
    real = flows_mod._require_app_backing_bot_active
    calls = {"n": 0}

    def racing(db, app_id):
        calls["n"] += 1
        if calls["n"] == 1:
            # Concurrent disable lands AFTER the pre-lock verdict; the stale
            # "active" answer must not authorize the grant minted below.
            db.execute("UPDATE auth_bots SET disabled = 1 WHERE id = ?", (bot.id,))
            return None
        return real(db, app_id)  # authoritative re-read under the held txn

    flows_mod._require_app_backing_bot_active = racing
    try:
        with pytest.raises(InvalidClientError):
            flow.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)
        assert calls["n"] >= 2, "app authority was never re-derived before mint"
    finally:
        flows_mod._require_app_backing_bot_active = real


def test_owner_locked_in_check_write_gap_denies_exchange(
    app_manager, auth_manager, test_user
):
    app, secret, _bot, flow, code = _setup(app_manager, auth_manager, test_user)
    real = flows_mod._require_code_owner_active
    calls = {"n": 0}

    def racing(db, user_id):
        calls["n"] += 1
        if calls["n"] == 1:
            db.execute(
                "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (test_user.id,)
            )
            return None
        return real(db, user_id)

    flows_mod._require_code_owner_active = racing
    try:
        with pytest.raises(InvalidGrantError):
            flow.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)
        assert calls["n"] >= 2, "owner authority was never re-derived before mint"
    finally:
        flows_mod._require_code_owner_active = real


def test_exchange_allowed_when_authority_unchanged(
    app_manager, auth_manager, test_user
):
    """Control: a live app and owner must still exchange (no over-hardening)."""
    app, secret, _bot, flow, code = _setup(app_manager, auth_manager, test_user)
    token = flow.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)
    assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id
