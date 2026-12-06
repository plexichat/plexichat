"""Regenerating a client secret must consume the app's outstanding OAuth codes.

A rotation revokes every ``app_oauth_tokens`` grant minted under the old
secret, but an unspent ``app_oauth_codes`` row is the paired bearer credential
that mints a BRAND NEW grant. Leaving those rows live lets a pre-rotation code
be exchanged after the rotation (with the newly installed secret) and escape
the grant revocation -- the gap the authorized-app, bot and password paths
already close. The code consume must share the rotation transaction.
"""

from typing import Any, cast

import pytest

from src.core.applications.exceptions import InvalidClientError, InvalidGrantError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret

REDIRECT = "https://rotation-codes.example.com/callback"
FLOW_CONFIG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}


def _setup(app_manager, user, name="Rotation Codes App"):
    app = app_manager.create_application(
        owner_id=user.id,
        name=name,
        redirect_uris=[REDIRECT],
    )
    client_secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    flow = OAuth2Flow(app_manager._db, FLOW_CONFIG)
    return app, client_secret, flow


@pytest.mark.applications
class TestClientSecretRotationConsumesCodes:
    def test_rotation_consumes_outstanding_codes(self, app_manager, test_user):
        app, old_secret, flow = _setup(app_manager, test_user)
        # One code already exchanged under the old secret, one still pending.
        used = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        flow.exchange_code(app.id, old_secret, cast(Any, used.code), REDIRECT)
        pending = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        row = app_manager._db.fetch_one(
            "SELECT used FROM app_oauth_codes WHERE id = ?", (pending.id,)
        )
        assert row["used"] == 0  # non-vacuous: the paired code really is live

        new_secret = app_manager.regenerate_client_secret(test_user.id, app.id)
        assert new_secret != old_secret

        row = app_manager._db.fetch_one(
            "SELECT used FROM app_oauth_codes WHERE id = ?", (pending.id,)
        )
        assert row["used"] == 1, "rotation left a pre-rotation code redeemable"

        # Even the NEW secret cannot redeem a consumed code.
        with pytest.raises(InvalidGrantError, match="already used"):
            flow.exchange_code(app.id, new_secret, cast(Any, pending.code), REDIRECT)
        # The old secret was replaced, so it cannot redeem either.
        with pytest.raises(InvalidClientError):
            flow.exchange_code(app.id, old_secret, cast(Any, pending.code), REDIRECT)

    def test_rotation_only_consumes_codes_of_target_application(
        self, app_manager, test_user
    ):
        app_a, _, flow_a = _setup(app_manager, test_user, "Rotation Target A")
        app_b, secret_b, flow_b = _setup(app_manager, test_user, "Rotation Other B")
        code_a = flow_a.create_authorization_code(
            app_a.id, test_user.id, REDIRECT, ["identify"]
        )
        code_b = flow_b.create_authorization_code(
            app_b.id, test_user.id, REDIRECT, ["identify"]
        )

        app_manager.regenerate_client_secret(test_user.id, app_a.id)

        row_a = app_manager._db.fetch_one(
            "SELECT used FROM app_oauth_codes WHERE id = ?", (code_a.id,)
        )
        row_b = app_manager._db.fetch_one(
            "SELECT used FROM app_oauth_codes WHERE id = ?", (code_b.id,)
        )
        assert row_a["used"] == 1
        assert row_b["used"] == 0, "rotation consumed an unrelated app's code"
        token_b = flow_b.exchange_code(
            app_b.id, secret_b, cast(Any, code_b.code), REDIRECT
        )
        assert token_b.application_id == app_b.id

    def test_code_consume_failure_rolls_back_rotation(
        self, app_manager, test_user, monkeypatch
    ):
        app, old_secret, flow = _setup(app_manager, test_user, "Rotation Rollback")
        before = app_manager._db.fetch_one(
            "SELECT client_secret_hash FROM app_applications WHERE id = ?", (app.id,)
        )["client_secret_hash"]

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
            app_manager.regenerate_client_secret(test_user.id, app.id)
        monkeypatch.undo()

        assert fired["done"], "injected failure never fired (vacuous test)"
        after = app_manager._db.fetch_one(
            "SELECT client_secret_hash FROM app_applications WHERE id = ?", (app.id,)
        )["client_secret_hash"]
        assert after == before, "secret hash changed despite a failed rotation"
        # Grants minted under the old secret are still live after the rollback.
        code = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        token = flow.exchange_code(app.id, old_secret, cast(Any, code.code), REDIRECT)
        assert flow.verify_access_token(token.access_token)["user_id"] == test_user.id
