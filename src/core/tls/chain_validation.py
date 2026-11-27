"""Certificate chain and hostname validation for configured TLS material.

A certificate that merely parses is not proof that the server is presenting a
usable identity: the chain may be broken, the leaf may be a CA, the certificate
may be expired, or the SAN may not cover the configured hostname. This module
checks all of those and, importantly, treats *any* parse failure as a refusal
rather than a "could not check, carry on" — a malformed PEM must never put a
server into HTTPS with an unverified identity.

The chain model is deliberately simple and closed: certificates are supplied
as one PEM bundle in leaf-to-root order; every signature is checked, the last
certificate must be a self-signed trust anchor, and hostname matching uses SAN
entries only (no Common Name fallback).
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable, Optional, Sequence

from src.core.security.hardening import bounded_int
from src.core.security.secrets import constant_time_compare

from .config_validation import (
    TLSConfigValidationError,
    validate_fingerprint,
    validate_hostname,
)
from .validation_cache import (
    DEFAULT_MAX_ENTRIES,
    DEFAULT_TTL_SECONDS,
    BoundedTTLCache,
    CacheStats,
)

MAX_CHAIN_CERTS = 10
MAX_CERT_BYTES = 1_000_000
_PEM_BLOCK = re.compile(
    rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL
)


class TLSChainError(ValueError):
    """A certificate chain, hostname or pin failed validation."""


@dataclass(frozen=True)
class ValidatedChain:
    """The parsed chain after every check passed."""

    leaf: Any
    certificates: tuple[Any, ...]
    hostname: Optional[str]


def _x509():
    try:
        from cryptography import x509
    except ImportError as exc:  # pragma: no cover - cryptography is a dependency
        raise TLSChainError(
            "cryptography is required for certificate validation"
        ) from exc
    return x509


def _as_utc(value: Any) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def load_certificates(
    pem_bytes: bytes,
    *,
    max_bytes: int = MAX_CERT_BYTES,
    max_certs: int = MAX_CHAIN_CERTS,
) -> list[Any]:
    """Parse a PEM bundle into certificates, failing closed on any parse error."""
    x509 = _x509()
    if not isinstance(pem_bytes, (bytes, bytearray)) or not pem_bytes:
        raise TLSChainError("certificate bundle is empty")
    bounded = bounded_int(max_bytes, "max_bytes", minimum=1, maximum=10 * 1024 * 1024)
    bounded_int(max_certs, "max_certs", minimum=1, maximum=100)
    if len(pem_bytes) > bounded:
        raise TLSChainError("certificate bundle is too large")

    blocks = _PEM_BLOCK.findall(bytes(pem_bytes))
    if not blocks:
        raise TLSChainError("certificate bundle has no PEM certificate block")
    if len(blocks) > max_certs:
        raise TLSChainError("certificate chain is too long")

    certificates: list[Any] = []
    for block in blocks:
        try:
            certificates.append(x509.load_pem_x509_certificate(block))
        except Exception as exc:
            # cryptography raises a family of ValueError/UnsupportedAlgorithm
            # types depending on the malformed field. All of them are fatal.
            raise TLSChainError("certificate could not be parsed") from exc
    return certificates


def _check_validity(cert: Any, now: datetime) -> None:
    try:
        if hasattr(cert, "not_valid_before_utc"):
            not_before = _as_utc(cert.not_valid_before_utc)
        else:
            not_before = _as_utc(cert.not_valid_before)
        if hasattr(cert, "not_valid_after_utc"):
            not_after = _as_utc(cert.not_valid_after_utc)
        else:
            not_after = _as_utc(cert.not_valid_after)
    except (AttributeError, TypeError, ValueError) as exc:
        raise TLSChainError("certificate validity dates could not be read") from exc
    if not_before > now or not_after < now:
        raise TLSChainError("certificate is not currently valid")


def _require_ca(cert: Any, x509: Any) -> None:
    """Require an issuer certificate to be a CA allowed to sign certificates.

    Signature verification alone is not proof of authority: any leaf whose
    private key is available can sign another certificate. RFC 5280 requires
    an issuer to assert ``basicConstraints.cA`` and, when KeyUsage is present,
    ``keyCertSign``. Without this, a forged non-CA "intermediate" is accepted.
    """
    try:
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound as exc:
        raise TLSChainError("issuer certificate has no BasicConstraints") from exc
    except (ValueError, TypeError) as exc:
        raise TLSChainError(
            "issuer certificate extensions could not be parsed"
        ) from exc
    if not basic.value.ca:
        raise TLSChainError("issuer certificate is not a CA")
    try:
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
    except x509.ExtensionNotFound:
        return
    except (ValueError, TypeError) as exc:
        raise TLSChainError("issuer certificate KeyUsage could not be parsed") from exc
    if not usage.value.key_cert_sign:
        raise TLSChainError("issuer certificate may not sign certificates")


def verify_chain(
    certificates: Sequence[Any], *, now: Optional[datetime] = None
) -> None:
    """Verify signatures, validity and basic constraints of an ordered chain."""
    x509 = _x509()
    if not certificates:
        raise TLSChainError("certificate chain is empty")
    moment = now or datetime.now(timezone.utc)
    moment = _as_utc(moment)

    for cert in certificates:
        _check_validity(cert, moment)

    leaf = certificates[0]
    try:
        basic = leaf.extensions.get_extension_for_class(x509.BasicConstraints)
    except x509.ExtensionNotFound as exc:
        raise TLSChainError("leaf certificate has no BasicConstraints") from exc
    except (ValueError, TypeError) as exc:
        raise TLSChainError("leaf certificate extensions could not be parsed") from exc
    if basic.value.ca:
        raise TLSChainError("leaf certificate must not be a CA")

    # Every issuer (intermediates and the trust anchor) must genuinely be a CA.
    # Skipping this let a non-CA certificate sign the leaf and still pass.
    for issuer in certificates[1:]:
        _require_ca(issuer, x509)

    for child, issuer in zip(certificates, certificates[1:]):
        try:
            child.verify_directly_issued_by(issuer)
        except Exception as exc:
            raise TLSChainError("certificate chain signature is invalid") from exc

    root = certificates[-1]
    if root.subject != root.issuer:
        raise TLSChainError("chain does not end in a self-signed trust anchor")
    try:
        root.verify_directly_issued_by(root)
    except Exception as exc:
        raise TLSChainError("trust anchor is not self-signed") from exc


def _dns_matches(pattern: str, hostname: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    hostname = hostname.lower().rstrip(".")
    if "*" not in pattern:
        return pattern == hostname
    if not pattern.startswith("*.") or "*" in pattern[2:]:
        return False
    suffix = pattern[2:]
    label, separator, rest = hostname.partition(".")
    return bool(separator and label and rest == suffix)


def verify_hostname(cert: Any, hostname: Any) -> str:
    """Require the certificate SAN to match ``hostname``; no CN fallback."""
    x509 = _x509()
    if not isinstance(hostname, str) or not hostname.strip():
        raise TLSChainError("hostname must be a non-empty string")
    host = hostname.strip().rstrip(".")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
        try:
            host = validate_hostname(host, field="hostname")
        except TLSConfigValidationError as exc:
            raise TLSChainError("hostname is malformed") from exc

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
    except x509.ExtensionNotFound as exc:
        raise TLSChainError("certificate has no SubjectAlternativeName") from exc
    except (ValueError, TypeError) as exc:
        raise TLSChainError("certificate SAN could not be parsed") from exc

    if address is not None:
        for entry in san.value.get_values_for_type(x509.IPAddress):
            if entry == address:
                return str(address)
        raise TLSChainError("certificate SAN does not cover the requested IP")

    for entry in san.value.get_values_for_type(x509.DNSName):
        if _dns_matches(str(entry), host):
            return host
    raise TLSChainError("certificate SAN does not cover the requested hostname")


def _leaf_pin_digest(cert: Any) -> str:
    """DER SHA-256 fingerprint of ``cert`` -- the value certificate pins bind to."""
    from cryptography.hazmat.primitives import serialization

    return hashlib.sha256(
        cert.public_bytes(serialization.Encoding.DER)
    ).hexdigest()


def verify_pin(
    cert: Any, pin: Any, *, leaf_digest: Optional[str] = None
) -> None:
    """Verify the leaf's DER SHA-256 fingerprint against a configured pin.

    A bundle may carry several pins, all binding to the same leaf. Callers
    iterating over pins should derive ``leaf_digest`` once with
    :func:`_leaf_pin_digest` and pass it here instead of making each pin
    re-serialize and re-hash the identical DER bytes.
    """
    try:
        expected = validate_fingerprint(pin, field="tls pin")
    except TLSConfigValidationError as exc:
        raise TLSChainError("certificate pin is malformed") from exc
    digest = (
        leaf_digest if leaf_digest is not None else _leaf_pin_digest(cert)
    )
    if not constant_time_compare(digest, expected):
        raise TLSChainError("certificate pin does not match the leaf")


def validate_certificate_bundle(
    pem_bytes: bytes,
    *,
    hostname: Optional[str] = None,
    pins: Iterable[Any] = (),
    now: Optional[datetime] = None,
) -> ValidatedChain:
    """Parse, verify and return a certificate bundle, refusing anything invalid."""
    certificates = load_certificates(pem_bytes)
    verify_chain(certificates, now=now)
    leaf = certificates[0]
    if hostname:
        verify_hostname(leaf, hostname)
    pins = tuple(pins)
    if pins:
        # Every pin binds to the same leaf: serialize + SHA-256 its DER once
        # rather than once per pin.
        leaf_digest = _leaf_pin_digest(leaf)
        for pin in pins:
            verify_pin(leaf, pin, leaf_digest=leaf_digest)
    return ValidatedChain(
        leaf=leaf,
        certificates=tuple(certificates),
        hostname=hostname,
    )


# Chain verification is expensive (PEM parsing plus a signature check per link)
# and startup/worker boot repeats it for the same certificate. Cache only fully
# validated results. The key is the certificate *content* digest together with
# the hostname and pins, so rotating the file or asking for another domain can
# never resume a verdict computed for different inputs. A TTL and the
# certificate validity window bound how long even an identical key is trusted.
_VALIDATION_CACHE: BoundedTTLCache[tuple, ValidatedChain] = BoundedTTLCache(
    DEFAULT_MAX_ENTRIES, DEFAULT_TTL_SECONDS
)


def _chain_valid_until(chain: ValidatedChain) -> Optional[datetime]:
    """Earliest notAfter in the chain, or ``None`` if it cannot be read.

    Returning ``None`` only means "no extra validity bound"; the TTL still
    applies and the certs were already fully validated before being cached.
    """
    earliest: Optional[datetime] = None
    for cert in chain.certificates:
        try:
            raw = getattr(cert, "not_valid_after_utc", None)
            if raw is None:
                raw = getattr(cert, "not_valid_after")
        except (AttributeError, TypeError, ValueError):
            return None
        try:
            value = _as_utc(raw)
        except (AttributeError, TypeError, ValueError):
            return None
        if earliest is None or value < earliest:
            earliest = value
    return earliest


def invalidate_validation_cache() -> None:
    """Drop cached validation results (call after regenerating certificates)."""
    _VALIDATION_CACHE.clear()


def validation_cache_stats() -> CacheStats:
    """Return counters for the validation cache (observability only)."""
    return _VALIDATION_CACHE.stats


def validate_certificate_file(
    cert_path: str,
    *,
    hostname: Optional[str] = None,
    pins: Iterable[Any] = (),
) -> ValidatedChain:
    """Read a certificate file and validate it with fail-closed semantics.

    Repeated calls for identical material reuse a bounded, short-lived cache of
    *successful* validations. Failures are never cached, and any change to the
    bytes, hostname or pins is a cache miss that re-runs every TLS check.
    """
    normalized_pins = tuple(pins)
    try:
        with open(cert_path, "rb") as handle:
            data = handle.read(MAX_CERT_BYTES + 1)
    except OSError as exc:
        raise TLSChainError("certificate file could not be read") from exc

    key = (str(cert_path), hashlib.sha256(data).hexdigest(), hostname, normalized_pins)
    cached = _VALIDATION_CACHE.get(key)
    if cached is not None:
        return cached

    result = validate_certificate_bundle(data, hostname=hostname, pins=normalized_pins)
    _VALIDATION_CACHE.put(key, result, valid_until=_chain_valid_until(result))
    return result


__all__ = [
    "MAX_CERT_BYTES",
    "MAX_CHAIN_CERTS",
    "TLSChainError",
    "ValidatedChain",
    "invalidate_validation_cache",
    "load_certificates",
    "validate_certificate_bundle",
    "validate_certificate_file",
    "validation_cache_stats",
    "verify_chain",
    "verify_hostname",
    "verify_pin",
]
