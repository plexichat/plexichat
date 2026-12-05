"""SEC-150: unparseable rate-limit IP sources share one sentinel bucket.

``canonical_rate_limit_ip`` keys the token-verify budget. Its underlying
canonicalizer returns unparseable text verbatim, which let a caller behind a
trusted proxy rotate junk X-Forwarded-For spellings to obtain a fresh bucket
per request. Every unparseable source must fold onto the existing sentinel.
"""

from src.core.auth.rate_limit_ip_principal import (
    UNKNOWN_IP_PRINCIPAL,
    canonical_rate_limit_ip,
)


def test_rotated_junk_ip_sources_share_one_token_verify_bucket():
    """Rotating junk identifiers cannot mint fresh rate-limit buckets."""
    junk_sources = (
        "not-an-ip",
        "junk-1",
        "junk-2",
        "junk-3",
        "   garbage spelling   ",
        "999.999.999.999",
        "totally bogus host",
    )
    keys = {f"token_verify:{canonical_rate_limit_ip(ip)}" for ip in junk_sources}
    assert keys == {f"token_verify:{UNKNOWN_IP_PRINCIPAL}"}, keys


def test_parseable_sources_keep_distinct_canonical_buckets():
    """Folding junk must not merge legitimate, distinct hosts."""
    assert canonical_rate_limit_ip("192.0.2.10") == "192.0.2.10"
    assert canonical_rate_limit_ip("2001:db8::1") == "2001:db8::1"
    assert canonical_rate_limit_ip("192.0.2.10") != canonical_rate_limit_ip(
        "192.0.2.11"
    )
    assert canonical_rate_limit_ip("192.0.2.10") != UNKNOWN_IP_PRINCIPAL
