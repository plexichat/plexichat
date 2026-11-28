"""OIDC ID-token audience binding: a multi-audience token must carry ``azp``.

OIDC Core 1.0 section 2 requires a client to reject an ID token whose ``aud``
lists several audiences unless an ``azp`` (authorized party) claim is present
and equals that client's own client_id.  Without that check a token minted for
a different client -- but which merely *lists* our client as a secondary
audience -- is accepted at the callback (audience confusion / token
substitution).  This exercises the claim-binding layer directly; the OIDC
transport/signature checks are covered elsewhere.
"""

import time

import pytest
from fastapi import HTTPException

from src.api.routes.auth.oauth import _validate_id_token_claims

CLIENT_ID = "our-client-id"


def _claims(aud, azp=None):
    now = int(time.time())
    claims = {
        "iss": "https://accounts.google.com",
        "aud": aud,
        "exp": now + 600,
        "iat": now,
        "sub": "victim-123",
    }
    if azp is not None:
        claims["azp"] = azp
    return claims


def _validate(claims):
    # oauth_config={} -> expected audience falls back to client_id and the
    # built-in google issuer allow-list applies; no live config is read.
    _validate_id_token_claims(
        {"alg": "RS256", "typ": "JWT"}, claims, "google", CLIENT_ID, {}
    )


@pytest.mark.auth
def test_single_audience_token_needs_no_azp():
    """Normal single-audience tokens (string or list) stay valid."""
    _validate(_claims(CLIENT_ID))
    _validate(_claims([CLIENT_ID]))


@pytest.mark.auth
def test_multi_audience_with_matching_azp_is_valid():
    _validate(_claims([CLIENT_ID, "another-client"], azp=CLIENT_ID))


@pytest.mark.auth
def test_multi_audience_without_azp_is_rejected():
    """aud lists us plus another client but no azp -> fail closed."""
    with pytest.raises(HTTPException) as exc:
        _validate(_claims([CLIENT_ID, "another-client"]))
    assert exc.value.status_code == 401
    assert "authorized party" in str(exc.value.detail).lower()


@pytest.mark.auth
def test_multi_audience_with_foreign_azp_is_rejected():
    """The audience-confusion shape: azp names a different client."""
    with pytest.raises(HTTPException) as exc:
        _validate(_claims([CLIENT_ID, "attacker-client"], azp="attacker-client"))
    assert exc.value.status_code == 401


@pytest.mark.auth
def test_multi_audience_with_malformed_azp_is_rejected():
    with pytest.raises(HTTPException):
        _validate(_claims([CLIENT_ID, "another-client"], azp=123))
    with pytest.raises(HTTPException):
        _validate(_claims([CLIENT_ID, "another-client"], azp=""))
