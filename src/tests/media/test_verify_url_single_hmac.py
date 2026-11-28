"""PERF-29: signed-URL verification signs each candidate HMAC only once.

``UrlSigner.verify_url`` used to recompute the identical HMAC up to four
times (three path permutations plus the full-URL fallback) because
``_build_signature_data`` canonically strips scheme/netloc and leading
slashes. These tests pin the call-count reduction with scalar assertions and
confirm that viewer binding, rejection and the 24h ceiling are unchanged.
"""

import time
from urllib.parse import urlparse

import pytest

from src.core.media.exceptions import SignatureInvalidError
from src.core.media.security.signing import (
    MAX_SIGNED_URL_EXPIRY_SECONDS,
    UrlSigner,
)

SIGNING_KEY = "perf29-verify-single-hmac-key-not-insecure-default"
PATH = "/api/v1/media/attachments/report.png"


def _candidate_data(signer, url, file_id, expires_at, user_id):
    """Reproduce the four candidate canonical data strings in source order."""
    base_url = signer._remove_signature_params(url)
    parsed = urlparse(base_url)
    path = parsed.path
    query = f"?{parsed.query}" if parsed.query else ""
    extra = {"uid": user_id} if user_id else None
    out = []
    for p in [path, path.lstrip("/"), "/" + path.lstrip("/")]:
        out.append(
            signer._build_signature_data(f"{p}{query}", file_id, expires_at, extra)
        )
    out.append(signer._build_signature_data(base_url, file_id, expires_at, extra))
    return out


def _counting_signer(signer, calls):
    real = signer._generate_signature

    def counting(data):
        calls.append(data)
        return real(data)

    signer._generate_signature = counting
    return signer


@pytest.mark.media
def test_equivalent_candidates_collapse_to_one_hmac():
    signer = UrlSigner(SIGNING_KEY)
    signed = signer.sign_url(PATH, 42, user_id=7, expires_in=3600)
    candidates = _candidate_data(signer, signed.url, 42, signed.expires_at, 7)

    # Evidence: all four candidates are byte-identical, so signing once is safe.
    assert len(candidates) == 4
    assert len(set(candidates)) == 1

    calls = []
    _counting_signer(signer, calls)
    tampered = signed.url.replace("sig=", "sig=x")
    with pytest.raises(SignatureInvalidError):
        signer.verify_url(tampered, current_user_id=7)

    # Before the fix this was 4 identical HMAC computations.
    assert len(calls) == 1, calls
    assert calls[0] == candidates[0]


@pytest.mark.media
def test_valid_url_and_viewer_binding_preserved():
    signer = UrlSigner(SIGNING_KEY)
    signed = signer.sign_url(PATH, 7, user_id=11, expires_in=3600)
    calls = []
    _counting_signer(signer, calls)

    assert signer.verify_url(signed.url, current_user_id=11) == (True, 7)
    assert len(calls) == 1
    # A wrong viewer is rejected before any HMAC is computed at all.
    with pytest.raises(SignatureInvalidError):
        signer.verify_url(signed.url, current_user_id=12)
    assert len(calls) == 1


@pytest.mark.media
def test_24h_ceiling_is_unchanged():
    assert MAX_SIGNED_URL_EXPIRY_SECONDS == 24 * 60 * 60
    signer = UrlSigner(SIGNING_KEY)
    signed = signer.sign_url(
        PATH, 9, user_id=3, expires_in=10 * MAX_SIGNED_URL_EXPIRY_SECONDS
    )
    remaining_ms = signed.expires_at - int(time.time() * 1000)
    assert remaining_ms <= MAX_SIGNED_URL_EXPIRY_SECONDS * 1000 + 2000
    assert signer.verify_url(signed.url, current_user_id=3)[0] is True
