"""Regression: authenticated refresh-token replay revokes the whole family.

``OAuth2Flow.refresh_token`` consumes a refresh token single-use via a
conditional UPDATE, but reuse detection used to only raise
``TokenRevokedError``: the replacement token pair minted by the first (theft)
redemption stayed live. A stolen refresh token could therefore be redeemed
once by an attacker, and when the victim later presented the same token the
reuse signal would not revoke the attacker's still-valid session.

Reuse detection now revokes every live token for that user on that
application. A wrong secret must not trigger family revocation (DoS) and must
not reveal the revoked state (no existence oracle).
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
        name="Replay Family App",
        redirect_uris=[REDIRECT],
    )
    secret, secret_hash = generate_client_secret()
    app_manager._db.execute(
        "UPDATE app_applications SET client_secret_hash = ? WHERE id = ?",
        (secret_hash, app.id),
    )
    flow = OAuth2Flow(app_manager._db, CONFIG)
    code = flow.create_authorization_code(app.id, test_user.id, REDIRECT, ["identify"])
    issued = flow.exchange_code(app.id, secret, code.code, REDIRECT)
    return app, secret, issued, flow


def _revoked(db, token_id):
    row = db.fetch_one("SELECT revoked FROM app_oauth_tokens WHERE id = ?", (token_id,))
    return bool(row["revoked"])


@pytest.mark.unit
def test_authenticated_replay_revokes_derived_token(app_manager, test_user):
    app, secret, issued, flow = _setup(app_manager, test_user)
    rotated = flow.refresh_token(app.id, secret, issued.refresh_token)
    assert rotated.access_token and rotated.refresh_token
    assert _revoked(app_manager._db, rotated.id) is False

    # The stolen refresh token is presented again by its rightful holder.
    with pytest.raises(TokenRevokedError):
        flow.refresh_token(app.id, secret, issued.refresh_token)

    # The pair minted by the first redemption is now dead as well.
    assert _revoked(app_manager._db, rotated.id) is True
    with pytest.raises(TokenRevokedError):
        flow.verify_access_token(rotated.access_token)


@pytest.mark.unit
def test_lost_single_use_claim_revokes_family(app_manager, test_user, monkeypatch):
    app, secret, issued, flow = _setup(app_manager, test_user)

    # Simulate two refreshes racing: the fast-path read still sees revoked = 0,
    # but another caller wins the conditional claim and mints the replacement
    # pair. The loser must still revoke that family -- otherwise a stolen
    # refresh token redeemed in the race window keeps a live session after the
    # replay is detected (same guarantee exchange_code already provides).
    class _LostClaimCursor:
        rowcount = 0

    real_execute = app_manager._db.execute

    def _fake_execute(sql, params=()):
        if (
            "UPDATE app_oauth_tokens SET revoked = 1 WHERE id = ? AND revoked = 0"
            in sql
        ):
            return _LostClaimCursor()
        return real_execute(sql, params)

    monkeypatch.setattr(app_manager._db, "execute", _fake_execute)

    with pytest.raises(InvalidGrantError, match="already used"):
        flow.refresh_token(app.id, secret, issued.refresh_token)

    assert _revoked(app_manager._db, issued.id) is True


@pytest.mark.unit
def test_wrong_secret_on_revoked_token_does_not_revoke_family(app_manager, test_user):
    app, secret, issued, flow = _setup(app_manager, test_user)
    rotated = flow.refresh_token(app.id, secret, issued.refresh_token)
    assert _revoked(app_manager._db, rotated.id) is False

    # A stranger who only knows the token id cannot use the replay path to
    # revoke somebody else's live session, nor learn that the token is revoked.
    # Keep the client secret valid; tamper only the refresh-token secret.
    parts = issued.refresh_token.split(".", 2)
    tampered = f"{parts[0]}.{parts[1]}.wrong_secret_value_123456"
    with pytest.raises(InvalidGrantError):
        flow.refresh_token(app.id, secret, tampered)

    assert _revoked(app_manager._db, rotated.id) is False
