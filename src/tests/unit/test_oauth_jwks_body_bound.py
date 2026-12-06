"""Regression tests for the JWKS response-body size bound.

PyJWT's ``PyJWKClient.fetch_data`` reads the whole JWKS response with
``json.load(response)``. It has a socket timeout but no Content-Length check,
no streaming read cap and no key-count validation. A pinned provider that is
compromised (or a MITM on a misconfigured host) can therefore return a huge
but otherwise valid JWKS and make the verifier parse all of it into memory.

These tests serve an oversized JWKS through the *real* pinned verification path
with only ``urllib.request.build_opener`` stubbed out, so they fail against the
unfixed code (the huge body is consumed and the token verifies) and pass once
the fetch is bounded and fails closed.
"""

import io
import json as _json
import time
import urllib.request
from unittest.mock import patch

import jwt as _jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import HTTPException
from jwt.algorithms import RSAAlgorithm

from src.api.routes.auth import oauth as oauth_mod

_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_KID = "body-bound-key"
# Comfortably above any sane JWKS (real provider sets are a few KB).
_OVERSIZE = 2 * 1024 * 1024


def _token():
    now = int(time.time())
    claims = {
        "iss": "https://accounts.google.com",
        "aud": "client-id",
        "sub": "user-123",
        "iat": now,
        "exp": now + 600,
    }
    return _jwt.encode(claims, _KEY, algorithm="RS256", headers={"kid": _KID})


def _jwk():
    jwk = RSAAlgorithm.to_jwk(_KEY.public_key(), as_dict=True)
    jwk.update({"kid": _KID, "use": "sig"})
    return jwk


def _oversized_body():
    """A *valid* JWKS with the real signing key plus a 2 MiB padding member."""
    prefix = _json.dumps({"keys": [_jwk()]})[:-1]
    return (prefix + ',"pad":"' + "A" * _OVERSIZE + '"}').encode()


class _FakeResponse:
    def __init__(self, body, *, declare_length=True):
        self._buf = io.BytesIO(body)
        self.headers = {"Content-Length": str(len(body))} if declare_length else {}
        self.bytes_read = 0
        self.max_read = 0

    def read(self, n=-1):
        self.max_read = max(
            self.max_read, n if n and n > 0 else len(self._buf.getvalue())
        )
        chunk = self._buf.read(n)
        self.bytes_read += len(chunk)
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, body, *, declare_length=True):
        self.body = body
        self.declare_length = declare_length
        self.response = None
        self.timeout = None

    def open(self, request, timeout=None):
        self.timeout = timeout
        self.response = _FakeResponse(self.body, declare_length=self.declare_length)
        return self.response


def _clear_cache():
    cache = getattr(oauth_mod, "_OIDC_JWKS_CLIENTS", None)
    if cache is not None:
        cache.clear()


def _verify():
    token = _token()
    header, claims = oauth_mod._decode_id_token(token)
    oauth_mod._validate_id_token_claims(header, claims, "google", "client-id", token)


def test_oversized_jwks_body_rejected_before_full_parse():
    """A 2 MiB JWKS declared via Content-Length must be refused, not parsed."""
    _clear_cache()
    body = _oversized_body()
    opener = _FakeOpener(body)
    with patch.object(urllib.request, "build_opener", return_value=opener):
        with pytest.raises(HTTPException) as exc:
            _verify()
    assert exc.value.status_code == 401
    assert opener.response.bytes_read < len(body), (
        "the oversized JWKS body was fully consumed before rejection "
        f"({opener.response.bytes_read} bytes read)"
    )


def test_oversized_jwks_body_without_content_length_rejected():
    """A lying/omitted Content-Length must not defeat the streaming read cap."""
    _clear_cache()
    body = _oversized_body()
    opener = _FakeOpener(body, declare_length=False)
    with patch.object(urllib.request, "build_opener", return_value=opener):
        with pytest.raises(HTTPException) as exc:
            _verify()
    assert exc.value.status_code == 401
    assert opener.response.bytes_read < len(body), (
        "streaming read was not capped: read "
        f"{opener.response.bytes_read} of {len(body)} bytes"
    )


def test_jwks_key_count_is_bounded():
    """A small-in-bytes but huge-in-count keys array must be refused."""
    _clear_cache()
    real = _jwk()
    keys = [{"kid": f"filler-{i}", "kty": "oct", "k": "AAAA"} for i in range(500)]
    keys.append(real)
    body = _json.dumps({"keys": keys}).encode()
    assert len(body) < 64 * 1024  # byte cap alone would not catch this
    opener = _FakeOpener(body)
    with patch.object(urllib.request, "build_opener", return_value=opener):
        with pytest.raises(HTTPException) as exc:
            _verify()
    assert exc.value.status_code == 401
