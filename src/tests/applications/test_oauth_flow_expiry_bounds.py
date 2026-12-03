"""OAuth code/access-token expiry must fail closed on a corrupt stored expiry.

``OAuth2Flow.exchange_code`` and ``OAuth2Flow.verify_access_token`` compare the
stored ``expires_at`` with a raw ``<`` operator against ``_current_time()``.
Unlike the email-verification, passkey-challenge and OAuth-state paths -- all
of which route the same field through the bounded, fail-closed
``is_expired``/``parse_expiry_ms`` helpers -- a corrupt stored expiry is
treated as "not yet expired":

  * a huge/out-of-range (post-year-2100) epoch-ms value compares as still live,
    turning a 10-minute authorization code or a short-lived access token into
    a permanent credential;
  * a non-numeric value raises ``TypeError`` out of the verifier (a 500)
    instead of denying the exchange/verification cleanly.

Every fixture below mints a real code/token through the manager first and
corrupts only the stored expiry, so the assertions are non-vacuous: a valid
credential really would be accepted if the raw comparison were still in place.
"""

from typing import Any, cast

import pytest

from src.core.applications.exceptions import (
    AuthorizationCodeExpiredError,
    TokenExpiredError,
)
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret
from src.core.auth.tokens import MAX_EXPIRY_MS

pytestmark = [pytest.mark.applications, pytest.mark.security]

_FLOW_CONFIG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}

# post-2100 epoch-ms (accepted as live by a raw ``< now``), and a non-numeric
# stored value (raises TypeError -> 500 through a raw comparison).
_CORRUPT_EXPIRIES = [
    MAX_EXPIRY_MS + 10_000,
    "not-an-expiry",
]


def _flow(app_manager) -> OAuth2Flow:
    return OAuth2Flow(app_manager._db, _FLOW_CONFIG)


@pytest.mark.parametrize("corrupt_expiry", _CORRUPT_EXPIRIES)
def test_corrupt_access_token_expiry_denied(app_manager, test_user, corrupt_expiry):
    app = app_manager.create_application(
        owner_id=test_user.id, name="TokenExpiryBounds App"
    )
    flow = _flow(app_manager)
    token = flow._create_token(
        application_id=app.id, user_id=test_user.id, scopes=["identify"]
    )
    app_manager._db.execute(
        "UPDATE app_oauth_tokens SET expires_at = ? WHERE id = ?",
        (corrupt_expiry, token.id),
    )

    # A real credential with a corrupt expiry must be denied as expired, never
    # accepted as live and never allowed to raise TypeError out of the verifier.
    with pytest.raises(TokenExpiredError):
        flow.verify_access_token(token.access_token)


@pytest.mark.parametrize("corrupt_expiry", _CORRUPT_EXPIRIES)
def test_corrupt_authorization_code_expiry_denied(
    app_manager, test_user, corrupt_expiry
):
    app = app_manager.create_application(
        owner_id=test_user.id,
        name="CodeExpiryBounds App",
        redirect_uris=["https://example.com/callback"],
    )
    flow = _flow(app_manager)
    code = flow.create_authorization_code(
        application_id=app.id,
        user_id=test_user.id,
        redirect_uri="https://example.com/callback",
        scopes=["identify"],
    )
    app_manager._db.execute(
        "UPDATE app_oauth_codes SET expires_at = ? WHERE id = ?",
        (corrupt_expiry, code.id),
    )
    client_secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )

    with pytest.raises(AuthorizationCodeExpiredError):
        flow.exchange_code(
            app.id,
            client_secret,
            cast(Any, code.code),
            "https://example.com/callback",
        )
