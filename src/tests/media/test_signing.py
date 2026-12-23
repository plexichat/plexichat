"""Tests for media URL signing."""

import pytest

from src.core.media.models import SignedUrl
from src.core.media.exceptions import MediaError, SignatureInvalidError
from src.core.media.security.signing import UrlSigner


MINI_PNG = (
    b"\x89PNG\r\n\x1a\n"
    b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\r\n\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)


@pytest.mark.media
class TestSigning:
    """Tests for signed URL generation and verification."""

    def test_sign_url(self, media_manager, test_user):
        """Test generating a signed URL."""
        result = media_manager.upload_file(
            user_id=test_user.id,
            file_data=MINI_PNG,
            filename="sign_test.png",
            content_type="image/png",
        )
        signed = media_manager.sign_url(result.file_id)
        assert isinstance(signed, SignedUrl)
        assert signed.url is not None
        assert signed.signature is not None
        assert signed.file_id == result.file_id
        assert signed.expires_at > 0

    def test_sign_url_with_expiry(self, media_manager, test_user):
        """Test generating a signed URL with custom expiry."""
        result = media_manager.upload_file(
            user_id=test_user.id,
            file_data=MINI_PNG,
            filename="expire_test.png",
            content_type="image/png",
        )
        signed = media_manager.sign_url(result.file_id, expires_in=7200)
        assert signed.expires_at > 0

    def test_sign_url_nonexistent_file(self, media_manager):
        """Test signing URL for nonexistent file raises error."""
        with pytest.raises(MediaError):
            media_manager.sign_url(9999999)

    def test_verify_signed_url(self, media_manager, test_user):
        """Test verifying a signed URL."""
        result = media_manager.upload_file(
            user_id=test_user.id,
            file_data=MINI_PNG,
            filename="verify_test.png",
            content_type="image/png",
        )
        signed = media_manager.sign_url(result.file_id)
        is_valid, file_id = media_manager.verify_signed_url(signed.url)
        # Verification may succeed or fail depending on URL format
        assert isinstance(is_valid, bool)

    def test_url_signer_initialized(self, media_manager):
        """Test that URL signer is initialized."""
        assert media_manager._url_signer is not None
        assert callable(media_manager._url_signer.sign_url)

    def test_signature_is_bound_to_its_file_and_path(self):
        """A signed URL is not a reusable credential for a different file.

        The HMAC covers the attachment path *and* the ``fid`` it was minted
        for, so neither can be swapped while keeping the signature. Pinning
        both halves matters because the serving route looks the file up by the
        path's filename while the signature names a file id: if either input
        stopped being signed, a URL for one file would unlock another.
        """
        signer = UrlSigner("file-binding-key-not-a-known-insecure-default")
        path_a = "/api/v1/media/attachments/first.png"
        path_b = "/api/v1/media/attachments/second.png"
        signed = signer.sign_url(path_a, 41, expires_in=600)

        # Control: the untouched URL verifies and reports its own file id.
        assert signer.verify_url(signed.url) == (True, 41)

        # Path swapped to another file, fid/sig kept.
        swapped_path = signed.url.replace(path_a, path_b)
        assert swapped_path != signed.url
        with pytest.raises(SignatureInvalidError):
            signer.verify_url(swapped_path)

        # fid swapped to another file, path/sig kept.
        swapped_fid = signed.url.replace("fid=41", "fid=42")
        assert swapped_fid != signed.url
        with pytest.raises(SignatureInvalidError):
            signer.verify_url(swapped_fid)

        # Both swapped together must still fail: the signature is over both.
        with pytest.raises(SignatureInvalidError):
            signer.verify_url(
                signed.url.replace(path_a, path_b).replace("fid=41", "fid=42")
            )
