"""OIDC ID-token audience binding: multi-audience tokens must carry a matching
``azp`` (authorized party) claim.

OIDC Core 1.0 section 2 requires a client to reject an ID token whose ``aud``
lists several audiences unless an ``azp`` claim is present and equals that
client's own client_id.  Without that check a token minted for a different
client -- but which merely *lists* our client as a secondary audience -- is
accepted at the callback, an audience-confusion / token-substitution
primitive.  Both validation entry points are exercised here: one with the
signature gate patched out so these tests target only the claim-binding layer
(the OIDC transport/signature checks are verified independently elsewhere),
and one driven directly through ``_validate_id_token_claims`` with an empty
oauth_config so the client_id fallback and google issuer allow-list apply.
"""

import time
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.routes.auth import oauth as oauth_mod
from src.api.routes.auth.oauth import _validate_id_token_claims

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


def _header():
    return {"alg": "RS256", "typ": "JWT"}


def _validate(claims):
    """Claim-binding path: config and signature verification patched out."""
    header = _header()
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


def _validate_with_empty_config(claims):
    """Direct path: oauth_config={} -> audience falls back to client_id and the
    built-in google issuer allow-list applies; no live config is read.

    This targets the claim-binding layer, so the signature gate is patched out
    exactly as in ``_validate`` (the transport/signature gate has its own
    regressions). The fifth positional parameter is ``id_token``, so a token
    string is passed and the empty snapshot is threaded as ``oauth_config``.
    """
    with patch.object(oauth_mod, "_verify_id_token_signature", lambda *a, **k: None):
        _validate_id_token_claims(_header(), claims, PROVIDER, CLIENT_ID, "a.b.c", {})


@pytest.mark.auth
def test_single_audience_token_needs_no_azp():
    """Normal single-audience tokens (string or list) stay valid (no new requirement)."""
    _validate(_claims([CLIENT_ID]))
    _validate(_claims(CLIENT_ID))
    _validate_with_empty_config(_claims([CLIENT_ID]))
    _validate_with_empty_config(_claims(CLIENT_ID))


@pytest.mark.auth
def test_multi_audience_with_matching_azp_is_valid():
    _validate(_claims([CLIENT_ID, "another-client"], azp=CLIENT_ID))
    _validate_with_empty_config(_claims([CLIENT_ID, "another-client"], azp=CLIENT_ID))


@pytest.mark.auth
def test_multi_audience_without_azp_is_rejected():
    """aud lists us plus another client but no azp -> must fail closed."""
    with pytest.raises(HTTPException) as exc:
        _validate(_claims([CLIENT_ID, "another-client"]))
    assert exc.value.status_code == 401
    assert "authorized party" in str(exc.value.detail).lower()

    with pytest.raises(HTTPException) as exc:
        _validate_with_empty_config(_claims([CLIENT_ID, "another-client"]))
    assert exc.value.status_code == 401
    assert "authorized party" in str(exc.value.detail).lower()


@pytest.mark.auth
def test_multi_audience_with_foreign_azp_is_rejected():
    """The classic audience-confusion shape: azp names a different client."""
    with pytest.raises(HTTPException) as exc:
        _validate(_claims([CLIENT_ID, "attacker-client"], azp="attacker-client"))
    assert exc.value.status_code == 401

    with pytest.raises(HTTPException) as exc:
        _validate_with_empty_config(
            _claims([CLIENT_ID, "attacker-client"], azp="attacker-client")
        )
    assert exc.value.status_code == 401


@pytest.mark.auth
def test_multi_audience_with_malformed_azp_is_rejected():
    with pytest.raises(HTTPException):
        _validate(_claims([CLIENT_ID, "another-client"], azp=123))
    with pytest.raises(HTTPException):
        _validate(_claims([CLIENT_ID, "another-client"], azp=""))
    with pytest.raises(HTTPException):
        _validate_with_empty_config(_claims([CLIENT_ID, "another-client"], azp=123))
    with pytest.raises(HTTPException):
        _validate_with_empty_config(_claims([CLIENT_ID, "another-client"], azp=""))
