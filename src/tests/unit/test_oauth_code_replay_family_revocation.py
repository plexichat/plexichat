"""Regression: authenticated authorization-code replay revokes derived tokens.

``OAuth2Flow.exchange_code`` enforces single use with a conditional UPDATE,
but reuse detection used to raise ``InvalidGrantError`` only. The access +
refresh token pair minted by the first (theft) redemption therefore stayed
live: replay was detected but the attacker's session did not die.

Reuse detection now revokes every live token for that user on that
application, and only after the code secret has been verified in constant
time (a guessed id must not revoke somebody else's tokens or reveal state).
"""

import pytest

from src.core.applications.exceptions import InvalidGrantError, TokenRevokedError
from src.core.applications.oauth.flows import OAuth2Flow
from src.core.applications.oauth.tokens import generate_client_secret

REDIRECT = "https://client.example.com/oauth/callback"
CONFIG = {
    "code_expiry_seconds": 600,
    "token_expiry_seconds": 604800,
    "refresh_enabled": True,
}


def _setup(app_manager, test_user):
    app = app_manager.create_application(
        owner_id=test_user.id,
        name="Code Replay Family App",
        redirect_uris=[REDIRECT],
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    flow = OAuth2Flow(app_manager._db, CONFIG)
    code = flow.create_authorization_code(
        app.id, test_user.id, REDIRECT, ["identify"]
    )
    return app, secret, code, flow


def _revoked(db, token_id):
    row = db.fetch_one(
        "SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token_id,)
    )
    return bool(row["revoked"])


@pytest.mark.unit
def test_authenticated_code_replay_revokes_derived_token_family(app_manager, test_user):
    app, secret, code, flow = _setup(app_manager, test_user)
    issued = flow.exchange_code(app.id, secret, code.code, REDIRECT)
    assert issued.access_token and issued.refresh_token
    assert _revoked(app_manager._db, issued.id) is False

    with pytest.raises(InvalidGrantError, match="already used"):
        flow.exchange_code(app.id, secret, code.code, REDIRECT)

    assert _revoked(app_manager._db, issued.id) is True
    with pytest.raises(TokenRevokedError):
        flow.verify_access_token(issued.access_token)
    with pytest.raises(TokenRevokedError):
        flow.refresh_token(app.id, secret, issued.refresh_token)


@pytest.mark.unit
def test_wrong_code_secret_does_not_revoke_family(app_manager, test_user):
    app, secret, code, flow = _setup(app_manager, test_user)
    issued = flow.exchange_code(app.id, secret, code.code, REDIRECT)

    parts = code.code.split(".", 2)
    tampered = f"{parts[0]}.{parts[1]}.wrong_secret_value_123456"
    with pytest.raises(InvalidGrantError):
        flow.exchange_code(app.id, secret, tampered, REDIRECT)

    assert _revoked(app_manager._db, issued.id) is False


@pytest.mark.unit
def test_lost_single_use_claim_revokes_family(app_manager, test_user, monkeypatch):
    app, secret, code, flow = _setup(app_manager, test_user)
    issued = flow.exchange_code(app.id, secret, code.code, REDIRECT)

    # Simulate two exchanges racing: the fast-path read still sees used = 0,
    # but another caller wins the conditional claim.
    class _LostClaimCursor:
        rowcount = 0

    real_execute = app_manager._db.execute

    def _fake_execute(sql, params=()):
        if "UPDATE app_oauth_codes SET used = 1" in sql:
            return _LostClaimCursor()
        return real_execute(sql, params)

    app_manager._db.execute(
        "UPDATE app_oauth_codes SET used = 0 WHERE id = ?", (code.id,)
    )
    monkeypatch.setattr(app_manager._db, "execute", _fake_execute)

    with pytest.raises(InvalidGrantError, match="already used"):
        flow.exchange_code(app.id, secret, code.code, REDIRECT)

    assert _revoked(app_manager._db, issued.id) is True
