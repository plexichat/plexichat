"""Regression: signed media URLs must be minted with a bounded lifetime.

``UrlSigner.sign_url`` used to honour an arbitrary caller-supplied
``expires_in``. A single call could mint a credential valid for years: for
uid-less (public) assets the attachment route honours the signature on the
strength of the HMAC alone, and a native S3 presigned URL bypasses that route's
ceiling entirely. The signer now clamps the effective lifetime to
``MAX_SIGNED_URL_EXPIRY_SECONDS`` while preserving negative (already-expired)
values and the short/default lifetimes the message and ticket paths rely on.
"""

import time

import pytest

from src.core.media._signing import _SigningMixin
from src.core.media.exceptions import (
    SignatureExpiredError,
    SignatureInvalidError,
)
from src.core.media.models import MediaFile, MediaType, StorageBackend
from src.core.media.security.signing import (
    MAX_SIGNED_URL_EXPIRY_SECONDS,
    UrlSigner,
)

SIGNING_KEY = "expiry-ceiling-regression-key-not-an-insecure-default"
PATH = "/api/v1/media/attachments/private.png"


def _now_ms():
    return int(time.time() * 1000)


def test_huge_expires_in_is_capped_at_signer():
    signer = UrlSigner(SIGNING_KEY, default_expiry=3600)
    before = _now_ms()
    signed = signer.sign_url(PATH, 123, user_id=7, expires_in=10 * 365 * 24 * 3600)

    lifetime = (signed.expires_at - before) / 1000.0
    assert lifetime <= MAX_SIGNED_URL_EXPIRY_SECONDS + 2, lifetime
    assert signed.expires_at <= _now_ms() + MAX_SIGNED_URL_EXPIRY_SECONDS * 1000
    # The bounded URL is still fully usable by its bound viewer.
    assert signer.verify_url(signed.url, current_user_id=7)[0] is True


def test_default_and_short_expiries_are_unchanged():
    signer = UrlSigner(SIGNING_KEY, default_expiry=3600)
    before = _now_ms()
    default_signed = signer.sign_url(PATH, 1, user_id=7)
    short_signed = signer.sign_url(PATH, 2, user_id=7, expires_in=60)
    assert 3598 <= (default_signed.expires_at - before) / 1000.0 <= 3602
    assert 58 <= (short_signed.expires_at - before) / 1000.0 <= 62


def test_negative_expiry_still_produces_an_expired_url():
    signer = UrlSigner(SIGNING_KEY, default_expiry=3600)
    signed = signer.sign_url(PATH, 1, user_id=7, expires_in=-1)
    with pytest.raises(SignatureExpiredError):
        signer.verify_url(signed.url, current_user_id=7)


def test_ceiling_does_not_weaken_viewer_binding():
    """The cap must not turn a user-bound URL into a reusable bearer token."""
    signer = UrlSigner(SIGNING_KEY, default_expiry=3600)
    signed = signer.sign_url(PATH, 1, user_id=7, expires_in=10 * 365 * 24 * 3600)
    assert signer.verify_url(signed.url, current_user_id=7)[0] is True
    with pytest.raises(SignatureInvalidError):
        signer.verify_url(signed.url, current_user_id=99)


def test_native_s3_presign_expiry_is_capped():
    """Native presigns skip the serving route, so cap them at mint time."""
    seen = {}

    class _FakeS3Storage:
        def is_encrypted(self, path):
            return False

        def generate_presigned_url(self, path, expires_in=3600, params=None):
            seen["expires_in"] = expires_in
            return "https://example.s3/object?X-Amz-Signature=deadbeef"

    class _Signer(_SigningMixin):
        def __init__(self):
            self._file = MediaFile(
                id=1,
                filename="stored.png",
                original_filename="secret.png",
                content_type="image/png",
                size=10,
                media_type=MediaType.IMAGE,
                storage_backend=StorageBackend.S3,
                storage_path="objects/stored.png",
            )
            self._config = {"signing_key": SIGNING_KEY}
            self._url_signer = UrlSigner(SIGNING_KEY)

        def get_file(self, file_id):
            return self._file if file_id == self._file.id else None

        def _get_storage_by_backend(self, backend):
            return _FakeS3Storage()

    before = _now_ms()
    signed = _Signer().sign_url(1, expires_in=10 * 365 * 24 * 3600)
    assert seen["expires_in"] == MAX_SIGNED_URL_EXPIRY_SECONDS
    assert (
        (signed.expires_at - before) / 1000.0 <= MAX_SIGNED_URL_EXPIRY_SECONDS + 2
    )
