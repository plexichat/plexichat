"""Audit of the JWKS key/caching layer behind OIDC ID-token verification.

The signature check itself is covered by ``test_oauth_attack_regressions.py``.
This module targets the *key/caching* layer it depends on: the verifier must
reuse one bounded, TTL'd, cooldown-protected JWKS client per pinned provider
instead of constructing a fresh one on every token verification. A fresh client
per call throws away PyJWT's cache lifetime and its unknown-kid refresh
cooldown, so every login refetches the JWKS and arbitrary kids can drive
unbounded refreshes.

These tests are non-vacuous: they fail against the pre-fix code, which calls
``PyJWKClient(jwks_url)`` inside the per-request verification function.
"""

import time
from unittest.mock import patch

import jwt as _jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from src.api.routes.auth import oauth as oauth_mod
from src.api.routes.auth.oauth import OIDC_JWKS_URLS

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_KID = "audit-key"


def _token(kid=_KID):
    now = int(time.time())
    claims = {
        "iss": "https://accounts.google.com",
        "aud": "cid",
        "sub": "u",
        "iat": now,
        "exp": now + 600,
    }
    return _jwt.encode(claims, _KEY, algorithm="RS256", headers={"kid": kid})


class CountingClient:
    """Stand-in for PyJWKClient that records construction and lookup calls."""

    instances = []

    def __init__(self, url, **kwargs):
        self.url = url
        self.kwargs = kwargs
        self.lookups = 0
        CountingClient.instances.append(self)

    def get_signing_key_from_jwt(self, token):
        self.lookups += 1
        presented = _jwt.get_unverified_header(token).get("kid")
        if presented != _KID:
            raise _jwt.PyJWKClientError("unknown kid")

        class _SigningKey:
            key = _KEY.public_key()

        return _SigningKey()


@pytest.fixture(autouse=True)
def _reset_jwks_state():
    cache = getattr(oauth_mod, "_OIDC_JWKS_CLIENTS", None)
    if cache is not None:
        cache.clear()
    CountingClient.instances = []
    yield
    if cache is not None:
        cache.clear()


def _verify(token):
    header, claims = oauth_mod._decode_id_token(token)
    oauth_mod._validate_id_token_claims(header, claims, "google", "cid", token)


def test_jwks_client_is_reused_not_rebuilt_per_verification():
    """Five verifications must share one client, not trigger five JWKS fetches."""
    with patch.object(_jwt, "PyJWKClient", CountingClient):
        token = _token()
        for _ in range(5):
            _verify(token)
    assert len(CountingClient.instances) == 1, (
        "JWKS client must be cached per provider; got "
        f"{len(CountingClient.instances)} constructions for 5 verifications "
        "(each rebuild forces an unbounded JWKS refetch)"
    )
    assert CountingClient.instances[0].lookups == 5


def test_jwks_client_uses_bounded_ttl_and_cooldown():
    """The shared client must bound TTL/cache size and throttle unknown-kid refresh."""
    with patch.object(_jwt, "PyJWKClient", CountingClient):
        _verify(_token())
    assert len(CountingClient.instances) == 1
    kw = CountingClient.instances[0].kwargs
    assert kw.get("cache_jwk_set") is True, "JWK-set TTL cache must be enabled"
    assert 0 < kw.get("lifespan", 0) <= 3600, "cache TTL must be finite and bounded"
    assert kw.get("cooldown_duration", 0) > 0, "unknown-kid refresh must be throttled"
    assert kw.get("cache_keys") is not True, (
        "the per-key LRU tier has no TTL and would let a revoked key live forever"
    )
    assert 0 < kw.get("timeout", 0) <= 30, "fetch timeout must be bounded"


def test_unknown_kid_still_fails_closed():
    """The cache change must not weaken the fail-closed unknown-kid gate."""
    with patch.object(_jwt, "PyJWKClient", CountingClient):
        with pytest.raises(Exception):
            _verify(_token(kid="attacker-kid"))


def test_jwks_sources_are_pinned_https_only():
    assert OIDC_JWKS_URLS
    for url in OIDC_JWKS_URLS.values():
        assert url.startswith("https://"), url
