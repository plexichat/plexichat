"""Rotating a bot token must retire its application's OAuth grants and codes.

A bot token is rotated precisely because the old credential may be stolen.
The OAuth access/refresh grants and unspent authorization codes minted for the
application that bot backs are paired credentials: verify_access_token() and
refresh_token() validate only the token row, never the bot's token_hash. If
rotation leaves those rows live, a holder of a pre-rotation grant or code keeps
acting as the authorizing user after the "compromised credential" was rotated.
disable_bot and delete_bot already close this; token rotation must too, and the
grant/code revokes must share the token_hash write's transaction.
"""

from typing import Any, cast
import uuid

import pytest

from src.core.applications.exceptions import InvalidGrantError, TokenRevokedError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret

REDIRECT = "https://za16.example.com/callback"
CFG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}


def _setup(app_manager, auth_manager, user, tag):
    app = app_manager.create_application(
        owner_id=user.id,
        name=f"ZA16 Bot Rotation App {tag}",
        redirect_uris=[REDIRECT],
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    bot = auth_manager.create_bot(
        owner_id=user.id,
        username=f"za16_{uuid.uuid4().hex[:10]}",
        display_name="ZA16 rotation bot",
    )
    app_manager._db.execute(
        "UPDATE app_applications SET bot_id = ? WHERE id = ?", (bot.id, app.id)
    )
    return app, secret, bot, OAuth2Flow(app_manager._db, CFG)


@pytest.mark.auth
class TestBotTokenRotationRetiresAppGrants:
    def test_rotation_revokes_grants_and_codes(
        self, app_manager, auth_manager, test_user
    ):
        app, secret, bot, flow = _setup(app_manager, auth_manager, test_user, "live")
        code1 = flow.create_authorization_code(
            application_id=app.id,
            user_id=test_user.id,
            redirect_uri=REDIRECT,
            scopes=["identify"],
        )
        token = flow.exchange_code(app.id, secret, cast(Any, code1.code), REDIRECT)
        # A pre-issued, unspent code is the bearer credential for a BRAND NEW
        # grant; leaving it live lets the rotation be undone by redemption.
        code2 = flow.create_authorization_code(
            application_id=app.id,
            user_id=test_user.id,
            redirect_uri=REDIRECT,
            scopes=["identify"],
        )
        assert token.refresh_token is not None
        # Non-vacuity: the grant and the pending code are genuinely live first.
        assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id
        before = app_manager._db.fetch_one(
            "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token.id,)
        )
        assert before["revoked"] == 0
        before_code = app_manager._db.fetch_one(
            "SELECT used FROM app_oauth_codes WHERE id = ?", (code2.id,)
        )
        assert before_code["used"] == 0

        assert auth_manager.regenerate_bot_token(test_user.id, bot.id)

        row = app_manager._db.fetch_one(
            "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token.id,)
        )
        assert row["revoked"] == 1, "rotation left an OAuth grant live"
        used = app_manager._db.fetch_one(
            "SELECT used FROM app_oauth_codes WHERE id = ?", (code2.id,)
        )
        assert used["used"] == 1, "rotation left a pre-rotation code redeemable"

        with pytest.raises(TokenRevokedError):
            flow.verify_access_token(token.access_token)
        with pytest.raises(TokenRevokedError):
            flow.refresh_token(app.id, secret, cast(Any, token.refresh_token))
        with pytest.raises(InvalidGrantError, match="already used"):
            flow.exchange_code(app.id, secret, cast(Any, code2.code), REDIRECT)

    def test_rotation_only_revokes_grants_of_target_bot(
        self, app_manager, auth_manager, test_user
    ):
        app_a, secret_a, bot_a, flow_a = _setup(
            app_manager, auth_manager, test_user, "target"
        )
        app_b, secret_b, _bot_b, flow_b = _setup(
            app_manager, auth_manager, test_user, "other"
        )
        code_a = flow_a.create_authorization_code(
            app_a.id, test_user.id, REDIRECT, ["identify"]
        )
        code_b = flow_b.create_authorization_code(
            app_b.id, test_user.id, REDIRECT, ["identify"]
        )
        token_a = flow_a.exchange_code(
            app_a.id, secret_a, cast(Any, code_a.code), REDIRECT
        )
        token_b = flow_b.exchange_code(
            app_b.id, secret_b, cast(Any, code_b.code), REDIRECT
        )

        auth_manager.regenerate_bot_token(test_user.id, bot_a.id)

        row_a = app_manager._db.fetch_one(
            "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token_a.id,)
        )
        row_b = app_manager._db.fetch_one(
            "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token_b.id,)
        )
        assert row_a["revoked"] == 1
        assert row_b["revoked"] == 0, "rotation revoked an unrelated bot's grants"
        assert (
            flow_b.verify_access_token(token_b.access_token)["user_id"] == test_user.id
        )

    def test_code_revoke_failure_rolls_back_rotation(
        self, app_manager, auth_manager, test_user, monkeypatch
    ):
        app, secret, bot, flow = _setup(
            app_manager, auth_manager, test_user, "rollback"
        )
        code = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        token = flow.exchange_code(app.id, secret, cast(Any, code.code), REDIRECT)
        before_hash = app_manager._db.fetch_one(
            "SELECT token_hash FROM auth_bots WHERE id = ?", (bot.id,)
        )["token_hash"]

        real_execute = app_manager._db.execute
        fired = {"done": False}

        class _InjectedFailure(RuntimeError):
            pass

        def execute(sql, *args, **kwargs):
            stmt = " ".join(str(sql).split())
            if not fired["done"] and "UPDATE app_oauth_codes SET used = 1" in stmt:
                fired["done"] = True
                raise _InjectedFailure("injected code-consume failure")
            return real_execute(sql, *args, **kwargs)

        monkeypatch.setattr(app_manager._db, "execute", execute)
        with pytest.raises(_InjectedFailure):
            auth_manager.regenerate_bot_token(test_user.id, bot.id)
        monkeypatch.undo()

        assert fired["done"], "injected failure never fired (vacuous test)"
        after_hash = app_manager._db.fetch_one(
            "SELECT token_hash FROM auth_bots WHERE id = ?", (bot.id,)
        )["token_hash"]
        assert after_hash == before_hash, "token hash changed despite a failed rotation"
        row = app_manager._db.fetch_one(
            "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token.id,)
        )
        assert row["revoked"] == 0, "grant revoked despite a failed rotation"
        assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id

    def test_rotation_without_application_still_returns_token(
        self, auth_manager, test_user
    ):
        bot = auth_manager.create_bot(
            owner_id=test_user.id,
            username=f"za16_{uuid.uuid4().hex[:10]}",
            display_name="ZA16 no-app bot",
        )
        assert auth_manager.regenerate_bot_token(test_user.id, bot.id)
