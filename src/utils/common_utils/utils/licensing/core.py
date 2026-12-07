"""
Licensing core module - Asymmetric cryptography-based license validation for Plexichat.

Uses Ed25519 for cryptographic signatures. Licenses are JSON-based with a base64-encoded
signature that can be verified using the embedded public key.

License File Format:
{
    "version": "1.0",
    "type": "standard",            # optional: "standard" | "commercial" | "test"
    "instance_id": "plexichat-prod-001",
    "issued_at": 1746292800,
    "expires_at": 1777828800,
    "features": {
        "bond": true,
        "advanced_automod": {"max_rules": 50},
        "sso": false,
        "all": true                 # meta-feature: enables every feature
    },
    "limits": {
        "max_users": 1000,
        "max_servers": 100
    },
    "allowed_hosts": ["127.0.0.1", "localhost", "::1"],  # test licenses only
    "signature": "base64_encoded_ed25519_signature"
}

A license with ``"all": true`` in its ``features`` map enables every feature
check (``has_feature`` returns True for any name). A license of ``type: "test"``
is a *provisional* license used by the CI self-test pipeline: it enables every
feature, requires no Ed25519 signature, and is restricted to ``allowed_hosts``
(defaulting to localhost). It is never valid for production use.
"""

import base64
import hashlib
import json
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, Optional

# The admin apply route validates the submitted license document (base64
# decode + JSON parse) before handing the identical bytes to
# ``apply_license_from_base64`` -> ``load_from_base64``, which parsed them
# again. Memoise the JSON derivation by a digest of the decoded bytes so
# one request pays a single parse. The key never holds the secret material,
# and malformed documents still raise at the call sites.
_LICENSE_DOCUMENT_PARSE_PREFIX = "license:document-parse:"


def parse_license_document_for_request(decoded_bytes: bytes) -> Any:
    """JSON-decode one license document at most once per request."""
    # Imported lazily: ``src.core.database.cache.request_local`` executes the
    # ``src.core`` package initializer, which pulls database, auth and settings
    # into memory. ``utils`` is imported by nearly every process (CLI
    # subcommands, migrations, tests) and this helper only runs on an admin
    # license apply, so a module-level import made every startup pay the whole
    # application core for a function it never calls.
    from src.core.database.cache.request_local import coalesced_cache_get

    digest = hashlib.sha256(decoded_bytes).hexdigest()
    return coalesced_cache_get(
        _LICENSE_DOCUMENT_PARSE_PREFIX + digest,
        loader=lambda: json.loads(decoded_bytes.decode("utf-8")),
    )


# Features that are always available regardless of license (base platform
# functionality that must never be gated behind a commercial license).
BASE_FEATURES = frozenset({"messaging"})

# Recognised license types. Anything else is treated as "standard".
LICENSE_TYPES = frozenset({"standard", "commercial", "enterprise", "test"})

# Default hosts a provisional/test license is permitted to serve from.
DEFAULT_TEST_ALLOWED_HOSTS = ("127.0.0.1", "localhost", "::1", "::ffff:127.0.0.1")

# The complete set of loopback spellings recognised for host restrictions.
# A provisional license is unsigned, so any host list it carries is
# untrusted; only these spellings may ever be used to widen its reach.
LOOPBACK_HOSTS = frozenset(DEFAULT_TEST_ALLOWED_HOSTS)


# Ed25519 verification of a license signature is an *invariant* of three things:
# the canonical signed payload, the signature bytes, and the verification key.
# None of them depend on wall-clock time or on the caller, so the verdict
# "this signature matches this document under this key" can be memoized safely.
# This matters for ``validate_license_payload`` (the admin /license/validate
# route): it builds a fresh LicenseManager per request, and an admin panel
# polling the same payload used to re-run the (import + key parse + verify) on
# every poll.
#
# The cache key is a digest of exactly those three inputs. A license change
# (edited features/limits/identity) changes the canonical payload, a re-sign
# changes the signature, and a key rotation changes the public key -- any of
# which yields a new key and a fresh verification, so a verdict can never be
# served across a license change. Bounded by entry count with LRU eviction: a
# hostile stream of distinct payloads cannot grow the process without limit.
# Only *successful* verifications are memoized; failures still raise every time
# (fail closed) and are never turned into a cached "valid" verdict.
_MAX_VERIFY_CACHE_ENTRIES = 64
_verify_result_cache: "OrderedDict[bytes, bool]" = OrderedDict()
_verify_cache_lock = threading.Lock()


def _signature_cache_key(
    public_key_bytes: bytes, signature_bytes: bytes, message: bytes
) -> bytes:
    """Content key for a signature verdict (length-prefixed to avoid collisions)."""
    digest = hashlib.sha256()
    digest.update(len(public_key_bytes).to_bytes(4, "big"))
    digest.update(public_key_bytes)
    digest.update(len(signature_bytes).to_bytes(4, "big"))
    digest.update(signature_bytes)
    digest.update(message)
    return digest.digest()


def clear_signature_verification_cache() -> None:
    """Drop memoized signature verdicts (call on key rotation / license swap).

    Content-keying already prevents a stale verdict from surviving a license
    change; this is an explicit full-invalidation hook for callers that want to
    force re-verification (and for tests).
    """
    with _verify_cache_lock:
        _verify_result_cache.clear()


class LicenseError(Exception):
    """Base exception for licensing errors."""

    pass


class InvalidLicenseError(LicenseError):
    """Raised when a license is malformed or has invalid structure."""

    pass


class SignatureVerificationError(LicenseError):
    """Raised when license signature verification fails."""

    pass


class ExpiredLicenseError(LicenseError):
    """Raised when a license has expired."""

    pass


class FeatureNotFoundError(LicenseError):
    """Raised when a requested feature is not found in the license."""

    pass


@dataclass
class License:
    """
    Represents a Plexichat license.

    Attributes:
        version: License format version (e.g., "1.0")
        instance_id: Unique identifier for this instance
        issued_at: Unix timestamp when license was issued
        expires_at: Unix timestamp when license expires (None = never)
        features: Dict of feature names to values (bool or dict for tiered)
        limits: Dict of resource limits
        signature: Base64-encoded Ed25519 signature
    """

    version: str
    instance_id: str
    issued_at: int
    expires_at: Optional[int]
    features: Dict[str, Any] = field(default_factory=dict)
    limits: Dict[str, Any] = field(default_factory=dict)
    type: str = "standard"
    allowed_hosts: List[str] = field(default_factory=list)
    signature: Optional[str] = None

    def __post_init__(self):
        """Validate license structure after creation."""
        if not self.version:
            raise InvalidLicenseError("License version cannot be empty")
        if not self.instance_id:
            raise InvalidLicenseError("Instance ID cannot be empty")
        if self.issued_at <= 0:
            raise InvalidLicenseError("Invalid issued_at timestamp")
        if self.expires_at is not None and self.expires_at <= self.issued_at:
            raise InvalidLicenseError("Expiry must be after issue date")
        if self.type not in LICENSE_TYPES:
            raise InvalidLicenseError(
                f"Unknown license type: {self.type!r} "
                f"(expected one of {sorted(LICENSE_TYPES)})"
            )


def canonical_license_payload(data: Mapping[str, Any]) -> Dict[str, Any]:
    """Return the canonical, signature-covered view of a license mapping.

    Signing and verification must agree *byte for byte* on what the Ed25519
    signature covers, or the two sides of the same check disagree:

    * :func:`sign_license` signs whatever mapping it is handed -- i.e. the
      license JSON as documented above, which may or may not carry ``type``
      and ``allowed_hosts``.
    * ``_verify_signature`` rebuilds the payload from the parsed License
      object, mirroring exactly how ``LicenseManager._parse_license_data``
      reads each key out of the raw mapping.

    Only fields actually present in the signed data are included. Fields
    that were never part of the signed payload (e.g. ``type`` and
    ``allowed_hosts`` on older vendor-signed licenses) are omitted rather
    than defaulted, so the canonical view matches what was signed.
    ``signature`` itself is never included.

    Every field the parser accepts and that influences what the license
    grants is listed here, mirroring the defaults in
    ``LicenseManager._parse_license_data`` for fields that are present.
    """
    result: Dict[str, Any] = {
        "version": data.get("version", "1.0"),
        "instance_id": data.get("instance_id", ""),
        "issued_at": data.get("issued_at", 0),
        "expires_at": data.get("expires_at"),
        "features": data.get("features", {}),
        "limits": data.get("limits", {}),
    }
    if "type" in data:
        result["type"] = data["type"]
    if "allowed_hosts" in data:
        result["allowed_hosts"] = list(data["allowed_hosts"] or [])
    return result


def _canonical_message(data: Mapping[str, Any]) -> bytes:
    """Serialize :func:`canonical_license_payload` deterministically."""
    return json.dumps(
        canonical_license_payload(data),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


@dataclass
class LicenseValidationResult:
    """Result of license validation."""

    is_valid: bool
    is_expired: bool
    is_signature_valid: bool
    instance_id: Optional[str] = None
    error_message: Optional[str] = None


class LicenseManager:
    """
    Manages license loading, validation, and feature checking.

    Uses Ed25519 for cryptographic verification. The public key is embedded
    in the application; private key is used only for signing licenses.
    """

    # Current license format version
    CURRENT_VERSION = "1.0"

    # Ed25519 public key for Plexichat (hardcoded, base64 encoded)
    # This is the ONLY public key that should verify licenses
    _PUBLIC_KEY_BASE64 = "".join(
        (
            "gBS50oix",
            "MLyikqv4",
            "Q/W3ME0c",
            "K0p5p1p2",
            "XS8KV8OK",
            "fTk=",
        )
    )

    def __init__(self, public_key_bytes: Optional[bytes] = None):
        """
        Initialize the LicenseManager.

        Args:
            public_key_bytes: Ed25519 public key bytes. If None, uses hardcoded key.
        """
        self._public_key = public_key_bytes
        self._license: Optional[License] = None
        self._license_source: Optional[str] = None
        self._raw_license_data: Optional[Dict[str, Any]] = None
        self._validation_result: Optional[LicenseValidationResult] = None

    def snapshot(self) -> tuple:
        """Capture the loaded-license state so a failed swap can be undone.

        ``apply_license_from_*`` loads a candidate license *before* it is
        validated. Without a snapshot, a candidate that fails validation
        would leave the manager holding a bad license (and the module
        demoted to free tier), silently revoking a working licence.
        """
        return (self._license, self._license_source, self._validation_result)

    def restore(self, snapshot: tuple) -> None:
        """Restore a snapshot captured by :meth:`snapshot`."""
        self._license, self._license_source, self._validation_result = snapshot

    @classmethod
    def set_public_key(cls, public_key_base64: str) -> None:
        """
        Set the hardcoded public key for verification.

        This should be called at module initialization with the
        official Plexichat public key.

        Args:
            public_key_base64: Base64-encoded Ed25519 public key (32 bytes)
        """
        cls._PUBLIC_KEY_BASE64 = public_key_base64

    def _get_public_key(self) -> bytes:
        """Get the public key bytes for verification."""
        if self._public_key is not None:
            return self._public_key
        if self._PUBLIC_KEY_BASE64:
            return base64.b64decode(self._PUBLIC_KEY_BASE64)
        raise LicenseError("No public key configured for license verification")

    def load_from_file(self, filepath: str) -> License:
        """
        Load a license from a JSON file.

        Args:
            filepath: Path to the license JSON file

        Returns:
            Loaded License object

        Raises:
            InvalidLicenseError: If file cannot be read or parsed
        """
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                data = json.load(f)
        except FileNotFoundError:
            raise InvalidLicenseError(f"License file not found: {filepath}")
        except json.JSONDecodeError as e:
            raise InvalidLicenseError(f"Invalid JSON in license file: {e}")
        except Exception as e:
            raise InvalidLicenseError(f"Cannot read license file: {e}")

        self._license_source = f"file:{filepath}"
        return self._parse_license_data(data)

    def load_from_base64(self, base64_data: str) -> License:
        """
        Load a license from a base64-encoded JSON string.

        This is useful for passing licenses via environment variables.

        Args:
            base64_data: Base64-encoded license JSON

        Returns:
            Loaded License object

        Raises:
            InvalidLicenseError: If data cannot be decoded or parsed
        """
        try:
            json_bytes = base64.b64decode(base64_data)
            data = parse_license_document_for_request(json_bytes)
        except Exception as e:
            raise InvalidLicenseError(f"Cannot decode base64 license data: {e}")

        self._license_source = "env:b64"
        return self._parse_license_data(data)

    def load_from_dict(self, data: Dict[str, Any]) -> License:
        """
        Load a license from a dictionary.

        Args:
            data: Dictionary containing license data

        Returns:
            Loaded License object
        """
        self._license_source = "dict"
        return self._parse_license_data(data)

    def _parse_license_data(self, data: Dict[str, Any]) -> License:
        """Parse license data dictionary into License object."""
        try:
            license_obj = License(
                version=data.get("version", "1.0"),
                instance_id=data.get("instance_id", ""),
                issued_at=data.get("issued_at", 0),
                expires_at=data.get("expires_at"),
                features=data.get("features", {}),
                limits=data.get("limits", {}),
                type=data.get("type", "standard"),
                allowed_hosts=list(data.get("allowed_hosts", []) or []),
                signature=data.get("signature"),
            )
            # Keep a copy of the raw signed data (minus the signature field)
            # so signature verification canonicalizes exactly what was signed,
            # including only fields that were actually present.
            raw = {k: v for k, v in data.items() if k != "signature"}
            self._raw_license_data = raw
            self._license = license_obj
            # A newly loaded license has not been validated yet. Drop any
            # verdict cached for a previously loaded license: entitlement
            # getters (has_feature/get_feature_config/get_feature_limit) rely
            # on lazy validation via ``_ensure_validated()``, which skips
            # revalidation while a "valid" verdict is still cached. Without
            # this reset, loading a forged/invalid license (e.g. a tampered
            # features map with a bad signature and no expiry) right after a
            # valid one made every feature gate answer from the new license's
            # data under the OLD valid verdict -- a full entitlement bypass.
            # ``validate()`` (or the module-level apply/reload helpers, which
            # call it) repopulates this on the next authoritative check.
            self._validation_result = None
            return license_obj
        except (TypeError, KeyError) as e:
            raise InvalidLicenseError(f"Invalid license structure: {e}")

    def validate(self) -> LicenseValidationResult:
        """
        Validate the loaded license.

        Checks:
        1. License structure is valid
        2. Signature is valid (if public key available)
        3. License has not expired

        Returns:
            LicenseValidationResult with detailed status
        """
        if self._license is None:
            return LicenseValidationResult(
                is_valid=False,
                is_expired=False,
                is_signature_valid=False,
                error_message="No license loaded",
            )

        now = int(time.time())

        is_test = self._license.type == "test"

        # Check expiration
        is_expired = False
        if self._license.expires_at is not None and now > self._license.expires_at:
            is_expired = True

        # Verify signature if we have a public key.
        # Provisional/test licenses are intentionally unsigned (the private
        # key is never embedded in a build) so signature verification is
        # skipped for them. Their safety comes from the localhost host
        # restriction and the prominent client banner, not from crypto.
        #
        # The exemption is keyed on the license carrying NO signature, never
        # on ``type`` alone. ``type`` is plain data inside the license file
        # and is only trustworthy once the signature over it has checked
        # out; keying the exemption off it let anyone rewrite
        # ``"type": "standard"`` to ``"type": "test"`` on an otherwise valid
        # signed license and switch signature verification off entirely --
        # and ``has_feature`` answers True for every feature on a test
        # license, so that rewrite was a full entitlement bypass. A license
        # that presents a signature is always verified, whatever it calls
        # itself.
        unsigned_provisional = is_test and not self._license.signature

        is_signature_valid = False
        signature_error = None

        if unsigned_provisional:
            is_signature_valid = True
        else:
            try:
                is_signature_valid = self._verify_signature()
            except Exception as e:
                signature_error = str(e)

        # Determine overall validity
        is_valid = is_signature_valid and not is_expired

        error_message = None
        if is_expired:
            error_message = "License has expired"
        elif not is_signature_valid:
            error_message = signature_error or "Invalid signature"

        self._validation_result = LicenseValidationResult(
            is_valid=is_valid,
            is_expired=is_expired,
            is_signature_valid=is_signature_valid,
            instance_id=self._license.instance_id if is_valid else None,
            error_message=error_message,
        )

        return self._validation_result

    def _verify_signature(self) -> bool:
        """
        Verify the license signature using Ed25519.

        Returns:
            True if signature is valid

        Raises:
            SignatureVerificationError: If verification fails
        """
        if not self._license or not self._license.signature:
            raise SignatureVerificationError("No signature present in license")

        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PublicKey,
            )
            from cryptography.exceptions import InvalidSignature

            public_key_bytes = self._get_public_key()

            # Canonical payload shared with ``sign_license`` -- see
            # ``canonical_license_payload``. We rebuild it from the raw
            # signed data (not the License object, which always carries
            # defaults for ``type`` and ``allowed_hosts``) so that a
            # vendor-signed license that omits those fields verifies
            # against exactly what was signed.
            message = _canonical_message(
                canonical_license_payload(self._raw_license_data or {})
            )

            signature_bytes = base64.b64decode(self._license.signature)

            # Memoize only the content-invariant crypto verdict. Expiry is
            # evaluated separately by ``validate()`` on every call, so a cached
            # "signature valid" can never keep an expired license alive.
            cache_key = _signature_cache_key(public_key_bytes, signature_bytes, message)
            with _verify_cache_lock:
                if _verify_result_cache.get(cache_key) is True:
                    return True

            public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
            try:
                public_key.verify(signature_bytes, message)
            except InvalidSignature:
                raise SignatureVerificationError("Signature verification failed")

            with _verify_cache_lock:
                _verify_result_cache[cache_key] = True
                _verify_result_cache.move_to_end(cache_key)
                while len(_verify_result_cache) > _MAX_VERIFY_CACHE_ENTRIES:
                    _verify_result_cache.popitem(last=False)
            return True

        except ImportError:
            raise SignatureVerificationError(
                "cryptography library required for license verification"
            )
        except Exception as e:
            raise SignatureVerificationError(f"Signature verification error: {e}")

    def _needs_revalidation(self) -> bool:
        """Return True when a cached "valid" verdict may be stale due to time.

        Validation is lazy and its result is cached, but expiry is inherently
        time-dependent: a license that was valid at startup can expire while a
        long-running server stays up. If the cached verdict is never revisited,
        every entitlement getter keeps serving the stale "valid" answer forever
        and the expiry date in the license is effectively ignored. Re-validate
        once a finite expiry has actually passed while the cache still claims
        the license is valid. Perpetual licenses (``expires_at is None``) never
        need this, so there is no recurring cost for the common case, and an
        already-invalid verdict stays invalid without repeated signature work.
        """
        if self._validation_result is None or not self._validation_result.is_valid:
            return False
        expires_at = self._license.expires_at if self._license else None
        if expires_at is None:
            return False
        return int(time.time()) > expires_at

    def _ensure_validated(self) -> None:
        """Run validation lazily, and re-check time-sensitive expiry.

        Feature/limit getters must not hand out license data from a license
        that has never been validated (e.g. expired or with a bad signature),
        so the first access triggers a full validation. Subsequent accesses
        re-run validation when the license may have crossed its expiry since
        the last check (see :meth:`_needs_revalidation`).
        """
        if self._validation_result is None or self._needs_revalidation():
            self.validate()

    def has_feature(self, feature_name: str, default: bool = False) -> bool:
        """
        Check if the license includes a specific feature.

        For boolean features, returns the boolean value.
        For tiered features (dict), returns True if feature exists.

        Args:
            feature_name: Name of the feature to check
            default: Default value if feature not found or license invalid

        Returns:
            True if feature is enabled, False otherwise
        """
        if self._license is None:
            return default

        self._ensure_validated()
        if self._validation_result and not self._validation_result.is_valid:
            return default

        # Base platform features are always available, independent of license.
        if feature_name in BASE_FEATURES:
            return True

        # Provisional/test licenses enable every feature.
        if self._license.type == "test":
            return True

        # The "all" meta-feature enables every feature listed in the license.
        if self._license.features.get("all"):
            return True

        feature_value = self._license.features.get(feature_name)

        if feature_value is None:
            return default

        # If it's a boolean, return directly
        if isinstance(feature_value, bool):
            return feature_value

        # If it's a dict (tiered feature), it exists and is enabled
        if isinstance(feature_value, dict):
            return True

        return default

    def get_feature_config(self, feature_name: str, default: Any = None) -> Any:
        """
        Get the full configuration for a tiered feature.

        Args:
            feature_name: Name of the feature
            default: Default value if feature not found

        Returns:
            Feature configuration (dict for tiered, bool for boolean)

        Example:
            config = manager.get_feature_config("advanced_automod")
            # Returns: {"max_rules": 50, "ai_enabled": true}
        """
        if self._license is None:
            return default

        self._ensure_validated()
        if self._validation_result and not self._validation_result.is_valid:
            return default

        return self._license.features.get(feature_name, default)

    def get_feature_limit(self, limit_name: str, default: Any = None) -> Any:
        """
        Get a specific limit from the license.

        Args:
            limit_name: Name of the limit (e.g., "max_users")
            default: Default value if limit not found

        Returns:
            Limit value
        """
        if self._license is None:
            return default

        self._ensure_validated()
        if self._validation_result and not self._validation_result.is_valid:
            return default

        return self._license.limits.get(limit_name, default)

    def get_instance_id(self) -> Optional[str]:
        """
        Get the instance ID from the license.

        Returns:
            Instance ID if license is valid, None otherwise
        """
        self._ensure_validated()
        if self._validation_result and self._validation_result.is_valid:
            return self._license.instance_id if self._license else None
        return None

    def get_license_type(self) -> str:
        """Return the license ``type`` ("standard", "test", ...)."""
        if self._license is None:
            return "standard"
        return self._license.type

    def is_provisional(self) -> bool:
        """Return True for provisional/test licenses (CI self-test only)."""
        return self.get_license_type() == "test"

    def get_allowed_hosts(self) -> List[str]:
        """Return the hosts this license is permitted to serve from.

        Provisional/test licenses default to localhost only; standard
        licenses have no host restriction (empty list = unrestricted).

        A provisional license carries no Ed25519 signature, so its
        ``allowed_hosts`` is plain, attacker-editable data. Trusting a
        non-loopback entry there would let anyone forge a test license -- which
        enables every feature and passes admin host checks -- and serve it from
        a public address, defeating the only guard that keeps provisional
        licenses out of production. Loopback entries are still honoured so a
        deployment can narrow the default set; non-loopback entries are
        dropped, and an all-non-loopback list falls back to the loopback
        defaults (fail closed).
        """
        if self._license is None:
            return []
        if self._license.type == "test":
            declared = self._license.allowed_hosts or list(DEFAULT_TEST_ALLOWED_HOSTS)
            loopback = [host for host in declared if host in LOOPBACK_HOSTS]
            return loopback or list(DEFAULT_TEST_ALLOWED_HOSTS)
        return list(self._license.allowed_hosts)

    def is_valid_for_host(self, client_ip: str) -> bool:
        """Check whether the license permits serving the given client host.

        Standard/commercial licenses are unrestricted. Provisional/test
        licenses are only valid when ``client_ip`` is in ``allowed_hosts``
        (defaulting to localhost).
        """
        allowed = self.get_allowed_hosts()
        if not allowed:
            return True
        localhost_variants = LOOPBACK_HOSTS
        client = (client_ip or "").strip()
        for host in allowed:
            if client == host:
                return True
            if host in localhost_variants and client in localhost_variants:
                return True
        return False

    def get_license_source(self) -> Optional[str]:
        """
        Get the source of the loaded license.

        Returns:
            Source identifier (e.g., "file:/path", "env:b64", "dict")
        """
        return self._license_source

    def is_valid(self) -> bool:
        """
        Check if the loaded license is valid.

        Returns:
            True if license is valid and not expired
        """
        self._ensure_validated()
        return self._validation_result.is_valid if self._validation_result else False

    def get_expiry_timestamp(self) -> Optional[int]:
        """
        Get the license expiry timestamp.

        Returns:
            Unix timestamp or None if no expiry
        """
        if self._license:
            return self._license.expires_at
        return None

    def to_dict(self) -> Dict[str, Any]:
        """
        Convert the license to a dictionary representation.

        Returns:
            Dictionary with all license fields
        """
        if self._license is None:
            return {}

        return {
            "version": self._license.version,
            "type": self._license.type,
            "instance_id": self._license.instance_id,
            "issued_at": self._license.issued_at,
            "expires_at": self._license.expires_at,
            "features": self._license.features,
            "limits": self._license.limits,
            "allowed_hosts": self.get_allowed_hosts(),
            "provisional": self.is_provisional(),
            "signature": self._license.signature,
        }


def generate_keypair() -> tuple[bytes, bytes]:
    """
    Generate a new Ed25519 keypair for license signing.

    This should only be used by the license signing authority.

    Returns:
        Tuple of (private_key_bytes, public_key_bytes)
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key()

        return (private_key.private_bytes_raw(), public_key.public_bytes_raw())
    except ImportError:
        raise LicenseError("cryptography library required for key generation")


def sign_license(private_key_bytes: bytes, license_data: Dict[str, Any]) -> str:
    """
    Sign license data with an Ed25519 private key.

    Args:
        private_key_bytes: 32-byte private key
        license_data: License data dictionary (without signature)

    Returns:
        Base64-encoded signature
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        private_key = Ed25519PrivateKey.from_private_bytes(private_key_bytes)

        # Sign the canonical payload rather than the raw mapping: the mapping
        # may carry a ``signature`` key (re-signing) or fields the parser
        # ignores, and either would yield a signature that never verifies.
        # See ``canonical_license_payload``.
        message = _canonical_message(license_data)

        signature = private_key.sign(message)
        return base64.b64encode(signature).decode("ascii")

    except ImportError:
        raise LicenseError("cryptography library required for signing")
