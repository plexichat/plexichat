"""Bounded-work guard: a multi-pin bundle derives the leaf DER digest once.

Every pin in one bundle binds to the SAME leaf certificate. Before the hoist,
validate_certificate_bundle() re-serialized the leaf to DER and re-ran SHA-256
once per pin -- N identical hashes of an invariant payload where one suffices.
"""

import hashlib
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

import src.core.tls.chain_validation as cv


def _bundle():
    now = datetime.now(timezone.utc)

    def key():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def cert(subject, issuer, public_key, signing_key, ca):
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(
                x509.BasicConstraints(ca=ca, path_length=None), critical=True
            )
            .add_extension(
                x509.KeyUsage(
                    True, False, True, False, False, ca, ca, False, False, False
                ),
                critical=True,
            )
            .sign(signing_key, hashes.SHA256())
        )

    root_key = key()
    root = cert(
        name("za149-root"), name("za149-root"), root_key.public_key(), root_key, True
    )
    leaf_key = key()
    leaf = cert(
        name("leaf.example.com"), root.subject, leaf_key.public_key(), root_key, False
    )
    pem = leaf.public_bytes(serialization.Encoding.PEM) + root.public_bytes(
        serialization.Encoding.PEM
    )
    return pem, leaf


class _CountingHashlib:
    """Proxy that counts only this module's hashlib.sha256 calls."""

    def __init__(self, real):
        self._real = real
        self.sha256_inputs = []

    def sha256(self, *args, **kwargs):
        self.sha256_inputs.append(args[0] if args else None)
        return self._real.sha256(*args, **kwargs)

    def __getattr__(self, name):
        return getattr(self._real, name)


def test_multi_pin_bundle_derives_leaf_digest_once(monkeypatch):
    pem, leaf = _bundle()
    digest = hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest()
    pins = [digest] * 6
    spy = _CountingHashlib(cv.hashlib)
    monkeypatch.setattr(cv, "hashlib", spy)

    result = cv.validate_certificate_bundle(pem, pins=pins)

    assert result.leaf.subject == leaf.subject
    expected = leaf.public_bytes(serialization.Encoding.DER)
    assert spy.sha256_inputs == [expected], (
        "leaf DER was hashed %d times for 6 pins" % len(spy.sha256_inputs)
    )


def test_verify_pin_public_api_still_hashes_without_precomputed_digest(monkeypatch):
    _, leaf = _bundle()
    digest = hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest()
    spy = _CountingHashlib(cv.hashlib)
    monkeypatch.setattr(cv, "hashlib", spy)

    cv.verify_pin(leaf, digest)

    assert len(spy.sha256_inputs) == 1
