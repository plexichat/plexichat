"""OIDC ID-token audience binding: multi-audience tokens must carry a matching
``azp`` (authorized party) claim.

OIDC Core 1.0 section 2 requires a client to reject an ID token whose ``aud``
lists several audiences unless an ``azp`` claim is present and equals that
client's own client_id.  Without that check a token minted for a different
client -- but which merely *lists* our client as a secondary audience -- is
accepted at the callback, an audience-confusion / token-substitution
primitive.  The signature gate is patched here so these tests exercise only
the claim-binding layer; the signature is verified independently elsewhere.
"""

import time
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.routes.auth import oauth as oauth_mod

PROVIDER = "google"
CLIENT_ID = "our-client-id"
REDIRECT = "https://app.example.com/oauth/callback"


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
    header = {"alg": "RS256", "typ": "JWT"}
    cfg = MagicMock()
    cfg.get.side_effect = lambda key, default=None: (
        {PROVIDER: {"client_id": CLIENT_ID}} if key == "oauth" else default
    )
    with (
        patch.object(oauth_mod, "config_util", cfg),
        patch.object(oauth_mod, "_verify_id_token_signature", lambda *a, **k: None),
    ):
        oauth_mod._validate_id_token_claims(
            header, claims, PROVIDER, CLIENT_ID, "a.b.c"
        )


@pytest.mark.auth
def test_single_audience_token_needs_no_azp():
    """A token addressed solely to us stays valid (no new requirement)."""
    _validate(_claims([CLIENT_ID]))


@pytest.mark.auth
def test_multi_audience_with_matching_azp_is_valid():
    _validate(_claims([CLIENT_ID, "another-client"], azp=CLIENT_ID))


@pytest.mark.auth
def test_multi_audience_without_azp_is_rejected():
    """aud lists us plus another client but no azp -> must fail closed."""
    with pytest.raises(HTTPException) as exc:
        _validate(_claims([CLIENT_ID, "another-client"]))
    assert exc.value.status_code == 401


@pytest.mark.auth
def test_multi_audience_with_foreign_azp_is_rejected():
    """The classic audience-confusion shape: azp names a different client."""
    with pytest.raises(HTTPException) as exc:
        _validate(_claims([CLIENT_ID, "attacker-client"], azp="attacker-client"))
    assert exc.value.status_code == 401
