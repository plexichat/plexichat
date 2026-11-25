"""Disabling 2FA must retire OAuth grants and trusted devices with the codes.

2FA disable is a credential transition. ``disable_2fa`` consumes authorization
codes and sessions, but an already-issued OAuth grant and a remembered device
are also bearer credentials that never re-read 2FA state. Leaving them live
lets a grant minted under the second factor keep working after the disable and
a device trusted under 2FA keep its bypass. Non-vacuous: the grant and the
device are proven live before the disable and dead/untrusted after it.
"""

import uuid
from typing import Any, cast
from unittest.mock import patch

import pyotp
import pytest

from src.core.applications.exceptions import TokenRevokedError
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


class TestTwoFactorDisableRevokesBearerCredentials:
    def test_oauth_grant_and_trusted_device_retired_on_disable(
        self, db, auth_manager, app_manager
    ) -> None:
        username = f"twofa_disable_bearer_{uuid.uuid4().hex[:8]}"
        fingerprint = f"fp_{uuid.uuid4().hex[:8]}"
        with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
            user = auth_manager.register(
                username, f"{username}@example.com", "TestPass123!"
            )
        with patch.object(encryption, "verify_password", return_value=True):
            auth_manager.login(
                username, "TestPass123!", device_info={"fingerprint": fingerprint}
            )

        setup = auth_manager.setup_2fa(user.id)
        totp = pyotp.TOTP(setup.secret)
        assert auth_manager.confirm_2fa(user.id, totp.now()) is True

        # Credentials established *under* the second factor.
        assert auth_manager.trust_device(user.id, fingerprint) is True
        app = app_manager.create_application(
            owner_id=user.id,
            name="2FA-disable grant App",
            redirect_uris=[REDIRECT],
        )
        secret, secret_hash = generate_client_secret()
        db.execute(
            "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
            (secret_hash, app.id),
        )
        flow = _flow(db)
        code = flow.create_authorization_code(
            app.id, user.id, REDIRECT, ["identify"]
        )
        token = flow.exchange_code(
            app.id, secret, cast(Any, code.code), REDIRECT
        ).access_token

        # Non-vacuity: both credentials are live before the transition.
        assert flow.verify_access_token(token), "grant was never valid"
        assert auth_manager.is_trusted_device(user.id, fingerprint) is True

        with patch.object(encryption, "verify_password", return_value=True):
            assert auth_manager.disable_2fa(user.id, "TestPass123!", totp.now()) is True

        # Both must die with the second factor.
        with pytest.raises(TokenRevokedError):
            flow.verify_access_token(token)
        assert auth_manager.is_trusted_device(user.id, fingerprint) is False
