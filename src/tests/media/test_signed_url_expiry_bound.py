"""SECURITY: signed media URLs must have a bounded lifetime.

``UrlSigner.sign_url`` accepted a caller-supplied ``expires_in`` with no
upper bound. A single call could mint a URL valid for years; for uid-less
(public) assets the attachment route honours such a signature with no
further access check, turning it into a near-permanent bearer credential.
The manager's native S3 presign path had the same unbounded input.

These tests pin a hard ceiling on the effective lifetime while preserving
short/default expiries and the negative-expiry ("already expired") behaviour
relied on elsewhere in the suite.
"""

import time

import pytest

from src.core.media.exceptions import SignatureExpiredError
from src.core.media.security.signing import UrlSigner

SIGNING_KEY = "bounded-expiry-test-key"

# Maximum permitted signed-URL lifetime, in seconds (24h). Kept in sync with
# MAX_SIGNED_URL_EXPIRY_SECONDS in src.core.media.security.signing.
MAX_EXPIRY_SECONDS = 86400

PATH = "/api/v1/media/attachments/secret.png"


def _now_ms():
    return int(time.time() * 1000)


def test_expires_in_is_capped_at_hard_ceiling():
    signer = UrlSigner(secret_key=SIGNING_KEY, default_expiry=3600)
    before = _now_ms()
    signed = signer.sign_url(
        PATH,
        123,
        user_id=7,
        expires_in=10 * 365 * 24 * 3600,  # ten years, in seconds
    )
    lifetime_s = (signed.expires_at - before) / 1000.0
    # Before the cap the full ten-year lifetime was honoured verbatim.
    assert lifetime_s <= MAX_EXPIRY_SECONDS + 2, lifetime_s
    assert signed.expires_at <= _now_ms() + MAX_EXPIRY_SECONDS * 1000


def test_default_expiry_within_ceiling_is_unchanged():
    signer = UrlSigner(secret_key=SIGNING_KEY, default_expiry=3600)
    before = _now_ms()
    signed = signer.sign_url(PATH, 1, user_id=7)
    lifetime_s = (signed.expires_at - before) / 1000.0
    assert 3598 <= lifetime_s <= 3602, lifetime_s


def test_short_explicit_expiry_is_preserved():
    signer = UrlSigner(secret_key=SIGNING_KEY, default_expiry=3600)
    before = _now_ms()
    signed = signer.sign_url(PATH, 1, user_id=7, expires_in=60)
    lifetime_s = (signed.expires_at - before) / 1000.0
    assert 58 <= lifetime_s <= 62, lifetime_s


def test_negative_expiry_still_produces_an_expired_url():
    signer = UrlSigner(secret_key=SIGNING_KEY, default_expiry=3600)
    signed = signer.sign_url(PATH, 1, user_id=7, expires_in=-1)
    # A negative/zero lifetime must not be clamped UP into a valid URL.
    with pytest.raises(SignatureExpiredError):
        signer.verify_url(signed.url, current_user_id=7)


def test_native_s3_presign_expiry_is_capped():
    """The direct-to-S3 presign path must enforce the same ceiling."""
    from src.core.media._signing import _SigningMixin
    from src.core.media.models import MediaFile, MediaType, StorageBackend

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
    lifetime_s = (signed.expires_at - before) / 1000.0

    assert seen["expires_in"] == MAX_EXPIRY_SECONDS
    assert lifetime_s <= MAX_EXPIRY_SECONDS + 2, lifetime_s
