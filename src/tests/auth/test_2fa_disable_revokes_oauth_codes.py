"""Disabling 2FA must consume outstanding OAuth authorization codes.

2FA disable is a credential transition, exactly like a password change/reset
and an account lock: sessions are revoked so a pre-2FA trusted session cannot
bypass the second factor. An OAuth authorization code is the bearer credential
that mints long-lived grants, and ``exchange_code`` only re-checks the owner's
``account_locked`` / ``deletion_status`` -- it never re-reads 2FA state. A code
minted while 2FA was enabled could otherwise be redeemed after the disable and
mint a fresh grant that never sees the transition. Non-vacuous: the same flow
redeems a code before the disable and is rejected with the stale code after.
"""

from typing import Any, cast
from unittest.mock import patch

import pyotp
import pytest

from src.core.applications.exceptions import InvalidGrantError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret
from src.utils import encryption

pytestmark = pytest.mark.auth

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


class TestTwoFactorDisableRevokesOAuthCodes:
    def test_code_minted_before_disable_cannot_be_exchanged(
        self, db, auth_manager, app_manager, test_user
    ) -> None:
        app = app_manager.create_application(
            owner_id=test_user.id,
            name="2FA-disable App",
            redirect_uris=[REDIRECT],
        )
        secret, secret_hash = generate_client_secret()
        app_manager._db.execute(
            "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
            (secret_hash, app.id),
        )
        flow = _flow(db)

        setup = auth_manager.setup_2fa(test_user.id)
        totp = pyotp.TOTP(setup.secret)
        auth_manager.confirm_2fa(test_user.id, totp.now())

        # Non-vacuity: a code genuinely redeems while 2FA is enabled.
        warm = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        assert flow.exchange_code(
            app.id, secret, cast(Any, warm.code), REDIRECT
        ).access_token

        # A second code is minted before the transition and left unspent.
        stale = flow.create_authorization_code(
            app.id, test_user.id, REDIRECT, ["identify"]
        )
        row = db.fetch_one(
            "SELECT used FROM app_oauth_codes WHERE id = ?", (stale.id,)
        )
        assert row and int(row["used"]) == 0

        with patch.object(encryption, "verify_password", return_value=True):
            assert (
                auth_manager.disable_2fa(
                    test_user.id, "TestPass123!", totp.now()
                )
                is True
            )

        # The credential transition consumed every outstanding code.
        row = db.fetch_one(
            "SELECT used FROM app_oauth_codes WHERE id = ?", (stale.id,)
        )
        assert row and int(row["used"]) == 1, "2FA disable left a live code"

        with pytest.raises(InvalidGrantError):
            flow.exchange_code(app.id, secret, cast(Any, stale.code), REDIRECT)
