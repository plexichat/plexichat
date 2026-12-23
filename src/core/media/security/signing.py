"""
URL signing with HMAC and expiration.
"""

import hmac
import hashlib
import time
import base64
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse
from typing import Optional, Tuple


from ...database.cache.request_local import coalesced_cache_get

from ..models import SignedUrl
from ..exceptions import SigningError, SignatureExpiredError, SignatureInvalidError


# A signed URL is a bearer credential. ``expires_in`` is a caller-supplied
# signing input with no natural ceiling, so bound the effective lifetime
# at mint time instead of trusting every caller (and every future one) to
# pick a sane window. An unbounded value could mint a credential valid for
# years -- especially dangerous for uid-less (public) assets, which the
# serving route honours on the signature alone with no per-file access
# re-check: a long-lived URL becomes a near-permanent bearer credential.
# The attachment-serving route enforces the same ceiling when *accepting*
# a signature; keeping it here also bounds native S3 presigns, which never
# pass through that route at all.
# Hard ceiling on the lifetime of any signed media URL: 24 hours.
# Negative values are left untouched so callers can still mint an
# already-expired URL.
MAX_SIGNED_URL_EXPIRY_SECONDS = 86400  # 24 * 60 * 60


class UrlSigner:
    """URL signing with HMAC-SHA256 and expiration."""

    def __init__(self, secret_key: str, default_expiry: int = 3600):
        """
        Initialize URL signer.

        Args:
            secret_key: Secret key for HMAC signing
            default_expiry: Default expiration time in seconds
        """
        if not secret_key:
            raise SigningError("Secret key is required")

        self._secret_key = secret_key.encode("utf-8")
        # Even a misconfigured, oversized default cannot outlive the ceiling.
        self._default_expiry = min(default_expiry, MAX_SIGNED_URL_EXPIRY_SECONDS)

    def sign_url(
        self,
        url: str,
        file_id: int,
        user_id: Optional[int] = None,
        expires_in: Optional[int] = None,
        extra_data: Optional[dict] = None,
    ) -> SignedUrl:
        """
        Sign a URL with HMAC and expiration.

        Args:
            url: URL to sign
            file_id: File ID for verification
            user_id: User ID authorized to view (None for public)
            expires_in: Expiration time in seconds (None for default)
            extra_data: Additional data to include in signature

        Returns:
            SignedUrl object

        A message listing can carry the same media file on many attachments
        and messages. Signing is a pure function of these inputs apart from
        the wall-clock expiry it embeds, so identical requests are coalesced
        within one request instead of recomputing the HMAC, the URL parse and
        the base64 encoding for every attachment. The viewer id is part of the
        key, so a URL signed for one credential can never be served to another;
        the memo is request-scoped and never outlives the request.
        """
        extra_key = None
        if extra_data:
            extra_key = tuple(sorted((str(k), str(v)) for k, v in extra_data.items()))
        cache_key = f"urlsign:{url}:{file_id}:{user_id}:{expires_in}:{extra_key}"

        def _sign() -> SignedUrl:
            return self._sign_url_uncached(
                url, file_id, user_id, expires_in, extra_data
            )

        signed = coalesced_cache_get(cache_key, loader=_sign)
        # ``SignedUrl`` is a mutable dataclass. Return a fresh instance to each
        # caller so one consumer cannot mutate what another observes.
        return SignedUrl(
            url=signed.url,
            expires_at=signed.expires_at,
            signature=signed.signature,
            file_id=signed.file_id,
        )

    def _sign_url_uncached(
        self,
        url: str,
        file_id: int,
        user_id: Optional[int] = None,
        expires_in: Optional[int] = None,
        extra_data: Optional[dict] = None,
    ) -> SignedUrl:
        """Compute a signed URL without the per-request coalescing layer."""
        expiry_seconds = expires_in or self._default_expiry
        # A caller-supplied lifetime must never exceed the hard ceiling. Only
        # clamp downwards: a negative (already-expired) value intentionally
        # keeps producing an expired URL, never widened.
        if expiry_seconds > MAX_SIGNED_URL_EXPIRY_SECONDS:
            expiry_seconds = MAX_SIGNED_URL_EXPIRY_SECONDS
        now_ms = int(time.time() * 1000)
        expires_at = now_ms + (expiry_seconds * 1000)

        # Include user_id in extra_data for signature binding
        if user_id:
            extra_data = extra_data or {}
            extra_data["uid"] = user_id

        signature_data = self._build_signature_data(
            url, file_id, expires_at, extra_data
        )
        signature = self._generate_signature(signature_data)

        signed_url = self._append_signature_params(
            url, file_id, expires_at, signature, user_id
        )

        return SignedUrl(
            url=signed_url,
            expires_at=expires_at,
            signature=signature,
            file_id=file_id,
        )

    def verify_url(
        self, url: str, current_user_id: Optional[int] = None
    ) -> Tuple[bool, int]:
        """
        Verify a signed URL.

        Args:
            url: Signed URL to verify
            current_user_id: Current user ID for authorization check

        Returns:
            Tuple of (is_valid, file_id)

        Raises:
            SignatureExpiredError: If URL has expired
            SignatureInvalidError: If signature is invalid
            AuthorizationError: If user is not authorized
        """
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        signature = params.get("sig", [None])[0]
        expires_str = params.get("exp", [None])[0]
        file_id_str = params.get("fid", [None])[0]
        user_id_str = params.get("uid", [None])[0]

        if not all([signature, expires_str, file_id_str]):
            raise SignatureInvalidError("Missing signature parameters")

        assert (
            signature is not None
            and expires_str is not None
            and file_id_str is not None
        )

        try:
            expires_at = int(expires_str)
            file_id = int(file_id_str)
            user_id = int(user_id_str) if user_id_str else None
        except ValueError:
            raise SignatureInvalidError("Invalid signature parameters")

        if int(time.time() * 1000) > expires_at:
            raise SignatureExpiredError("Signed URL has expired")

        # SECURITY: Verify that the current user matches the signed user_id
        if user_id is not None:
            if current_user_id is None or int(current_user_id) != user_id:
                raise SignatureInvalidError("User not authorized to access this URL")

        base_url = self._remove_signature_params(url)

        # Robust verification: Try matching against path-only signatures
        parsed_base = urlparse(base_url)
        path = parsed_base.path
        if parsed_base.params:
            # ``urlparse`` moves a trailing ``;params`` out of the path, but it
            # is still part of the path the request is routed on and is covered
            # by the HMAC (see ``_build_signature_data``).
            path = f"{path};{parsed_base.params}"
        query = f"?{parsed_base.query}" if parsed_base.query else ""

        extra_data = {"uid": user_id} if user_id else None

        # Collect the same candidates in the same order as before, but sign
        # each DISTINCT canonical data string only once. Canonicalisation in
        # _build_signature_data strips scheme/netloc and leading slashes, so
        # the path permutations and the full-URL fallback are almost always
        # byte-identical; the old loop recomputed the same HMAC up to four
        # times on every rejected (or legacy absolute) URL. Signing is pure,
        # so this pass is observationally identical: the first matching
        # candidate still accepts and no candidate is skipped.
        candidates: list[str] = []
        for p in [path, path.lstrip("/"), "/" + path.lstrip("/")]:
            check_url = f"{p}{query}"
            expected_data = self._build_signature_data(
                check_url, file_id, expires_at, extra_data
            )
            if expected_data not in candidates:
                candidates.append(expected_data)
        expected_data_full = self._build_signature_data(
            base_url, file_id, expires_at, extra_data
        )
        if expected_data_full not in candidates:
            candidates.append(expected_data_full)

        sig_bytes = signature.encode("utf-8", "ignore")
        for expected_data in candidates:
            expected_sig = self._generate_signature(expected_data)
            if hmac.compare_digest(sig_bytes, expected_sig.encode()):
                return True, file_id

        raise SignatureInvalidError("Invalid signature")

    def _build_signature_data(
        self,
        url: str,
        file_id: int,
        expires_at: int,
        extra_data: Optional[dict],
    ) -> str:
        """Build the data string to sign."""
        # Canonicalize by removing protocol/netloc if present and stripping leading slashes
        parsed = urlparse(url)
        path = parsed.path
        if parsed.params:
            # ``urlparse`` splits a trailing ``;params`` off the final path
            # segment, but that component is still part of the request path:
            # without it here, a signature minted for ``/a.png`` also verified
            # for ``/a.png;anything`` (the signature did not cover the exact
            # path). Keep it in the signed material in its original position.
            path = f"{path};{parsed.params}"
        if parsed.query:
            path += f"?{parsed.query}"

        clean_url = path.lstrip("/")
        parts = [clean_url, str(file_id), str(expires_at)]

        if extra_data:
            # Sort extra data to ensure consistent signature
            for key in sorted(extra_data.keys()):
                parts.append(f"{key}={extra_data[key]}")

        return "|".join(parts)

    def _generate_signature(self, data: str) -> str:
        """Generate HMAC-SHA256 signature."""
        signature = hmac.new(
            self._secret_key,
            data.encode("utf-8"),
            hashlib.sha256,
        ).digest()

        return base64.urlsafe_b64encode(signature).decode("utf-8").rstrip("=")

    def _append_signature_params(
        self,
        url: str,
        file_id: int,
        expires_at: int,
        signature: str,
        user_id: Optional[int] = None,
    ) -> str:
        """Append signature parameters to URL."""
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        params["fid"] = [str(file_id)]
        params["exp"] = [str(expires_at)]
        params["sig"] = [signature]
        if user_id:
            params["uid"] = [str(user_id)]

        flat_params = []
        for key, values in params.items():
            for value in values:
                flat_params.append((key, value))

        new_query = urlencode(flat_params)

        return urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                new_query,
                parsed.fragment,
            )
        )

    def _remove_signature_params(self, url: str) -> str:
        """Remove signature parameters from URL."""
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        for key in ["sig", "exp", "fid", "uid"]:
            params.pop(key, None)

        flat_params = []
        for key, values in params.items():
            for value in values:
                flat_params.append((key, value))

        new_query = urlencode(flat_params)

        return urlunparse(
            (
                parsed.scheme,
                parsed.netloc,
                parsed.path,
                parsed.params,
                new_query,
                parsed.fragment,
            )
        )

    def get_expiry_time(self, url: str) -> Optional[int]:
        """
        Get expiration timestamp from signed URL.

        Args:
            url: Signed URL

        Returns:
            Expiration timestamp in seconds, or None if not found
        """
        parsed = urlparse(url)
        params = parse_qs(parsed.query)

        expires_str = params.get("exp", [None])[0]
        if expires_str:
            try:
                return int(expires_str)
            except ValueError:
                pass

        return None

    def is_expired(self, url: str) -> bool:
        """
        Check if signed URL has expired.

        Args:
            url: Signed URL

        Returns:
            True if expired
        """
        expiry_ms = self.get_expiry_time(url)
        if expiry_ms is None:
            return True
        return int(time.time() * 1000) > expiry_ms
