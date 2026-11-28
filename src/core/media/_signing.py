# pyright: reportAttributeAccessIssue=false
"""
URL-signing methods mixed into MediaManager.
"""

import os
import base64
import time
import logging
from typing import Optional, Tuple

from .models import StorageBackend, SignedUrl
from .exceptions import MediaError, SignatureInvalidError, SignatureExpiredError
from .security import UrlSigner
from .security.signing import MAX_SIGNED_URL_EXPIRY_SECONDS

# This module logs through a plain ``logging.getLogger(__name__)`` logger, not
# ``AppLogger``, so it never receives the on-disk ``SanitizingFilter``. The
# ``file.filename`` logged on the S3-signing fallback path is caller-supplied
# and upload sanitisation only drops C0/DEL, leaving U+0085 (NEL), U+2028/U+2029
# and bidi controls intact. Those are line breaks / invisible direction changes
# for log shippers and the admin log viewer, so one crafted filename can forge
# extra entries in the captured disk/SIEM log (CWE-117). Install the same
# sink-level guard ``AppLogger`` uses so every line from this module is
# neutralised; the guard escapes control characters visibly rather than dropping
# them, keeping audit content readable.
from src.utils.common_utils.utils.logger.core import SanitizingFilter

logger = logging.getLogger(__name__)
logger.addFilter(SanitizingFilter())

# Keys that must never be used to sign URLs - they are publicly known.
_INSECURE_SIGNING_KEYS = {
    "",
    "change-this-secret-key",
    "CHANGE_THIS_SIGNING_KEY",
    "change-me",
    "changeme",
}


class _SigningMixin:
    """URL-signing methods mixed into MediaManager."""

    def _init_url_signer(self) -> UrlSigner:
        secret_key = self._config.get("signing_key")
        if not secret_key or secret_key in _INSECURE_SIGNING_KEYS:
            # No secure signing key configured: generate an ephemeral per-process
            # key rather than falling back to a publicly-known default that anyone
            # could use to forge signed URLs / proxy tokens.
            secret_key = base64.b64encode(os.urandom(32)).decode()
            self._config["signing_key"] = secret_key
            logger.warning(
                "MEDIA_SIGNING_KEY is not configured or uses an insecure default; "
                "generated an ephemeral signing key for this process. Set a stable, "
                "secret signing_key in config to keep signed URLs valid across restarts."
            )
        return UrlSigner(
            secret_key=secret_key,
            default_expiry=self._config.get("signing_expiry", 3600),
        )

    def sign_url(
        self,
        file_id: int,
        expires_in: Optional[int] = None,
        params: Optional[dict] = None,
        user_id: Optional[int] = None,
        url: Optional[str] = None,
    ) -> SignedUrl:
        """
        Sign a URL for ``file_id``.

        Args:
            file_id: Media file ID
            expires_in: Signature lifetime in seconds
            params: Optional storage-specific parameters
            user_id: User authorized to use this URL. When provided the
                uid is embedded in the signature and enforced during
                verification so a leaked URL is useless to other users.
                Leave ``None`` only for intentionally public assets.
            url: Explicit URL to sign (e.g. the attachment proxy path).
                When omitted the URL is derived from the storage backend.
        """
        if url:
            return self._url_signer.sign_url(
                url, file_id, expires_in=expires_in, user_id=user_id
            )

        file = self.get_file(file_id)
        if not file:
            raise MediaError("File not found")

        # A caller-supplied user_id means this URL MUST be bound to that
        # viewer: the HMAC embeds uid and the media proxy route rechecks
        # per-file access on every use. A native S3 presigned URL is an
        # unbound bearer credential - it carries no uid and bypasses the
        # app's access checks entirely, so anyone holding it gets the bytes.
        # Never degrade a viewer-bound signing request to one. Route it
        # through the proxy instead; native presigning stays available only
        # for explicitly public (uid-less) callers such as remote transcription
        # providers.
        if user_id is not None:
            return self._url_signer.sign_url(
                f"/api/v1/media/attachments/{file.filename}",
                file_id,
                expires_in=expires_in,
                user_id=user_id,
            )

        storage = self._get_storage_by_backend(file.storage_backend.value)
        is_encrypted = storage.is_encrypted(file.storage_path)

        if is_encrypted:
            proxy_url = f"/api/v1/media/attachments/{file.filename}"
            return self._url_signer.sign_url(
                proxy_url, file_id, expires_in=expires_in, user_id=user_id
            )

        if file.storage_backend == StorageBackend.S3:
            if hasattr(storage, "generate_presigned_url"):
                # Native presigned URLs are unbound bearer credentials:
                # they bypass the proxy route's TTL gate entirely, so the
                # ceiling has to be applied at mint time as well. Bound the
                # native presign lifetime too: an unbounded ``expires_in``
                # would mint a direct-to-S3 bearer credential valid for
                # years. Only clamp downwards so a negative value still
                # produces an already-expired URL.
                requested_expiry = expires_in or 3600
                presign_expiry = min(
                    requested_expiry, MAX_SIGNED_URL_EXPIRY_SECONDS
                )
                url = storage.generate_presigned_url(
                    file.storage_path, presign_expiry, params=params
                )
                if not url:
                    raise RuntimeError(
                        f"S3 presign returned no URL for {file.filename}"
                    )
                return SignedUrl(
                    url=url,
                    expires_at=int(time.time() * 1000) + (presign_expiry * 1000),
                    signature="native",
                    file_id=file_id,
                )
            logger.warning(
                f"S3 native signing unavailable for {file.filename}, "
                f"falling back to proxy"
            )
            proxy_url = f"/api/v1/media/attachments/{file.filename}"
            return self._url_signer.sign_url(
                proxy_url, file_id, expires_in=expires_in, user_id=user_id
            )

        url = storage.get_url(file.storage_path)
        return self._url_signer.sign_url(
            url, file_id, expires_in=expires_in, user_id=user_id
        )

    def verify_signed_url(
        self, url: str, current_user_id: Optional[int] = None
    ) -> Tuple[bool, int]:
        try:
            return self._url_signer.verify_url(url, current_user_id=current_user_id)
        except (SignatureInvalidError, SignatureExpiredError):
            return False, 0
