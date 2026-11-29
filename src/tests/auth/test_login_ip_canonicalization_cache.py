"""Regression: login source-IP canonicalization is hoisted across derivations.

A single login derives the canonical source IP from the same presented address
several times (global budget check, global failure record, per-user throttle,
failed-login bookkeeping). Canonicalization is a pure function of that address,
so the repeated derivations reuse one bounded cached value instead of re-parsing
it. This test pins both the unchanged output and the reuse.
"""

from types import SimpleNamespace

import pytest

from src.core.auth.managers.session.login import LoginMixin, _canonical_source_ip
from src.core.ratelimit.manager.principals import INVALID_IP_PRINCIPAL

pytestmark = pytest.mark.unit


def test_canonicalization_output_is_unchanged():
    assert _canonical_source_ip("::ffff:198.51.100.7") == "198.51.100.7"
    assert _canonical_source_ip("2001:0db8::1") == "2001:db8::1"
    assert _canonical_source_ip("fe80::1%eth0") == "fe80::1"
    assert _canonical_source_ip(" 192.0.2.9 ") == "192.0.2.9"
    assert _canonical_source_ip("not-an-ip") == INVALID_IP_PRINCIPAL
    assert _canonical_source_ip(None) is None


def test_repeated_derivation_reuses_the_hoisted_value():
    _canonical_source_ip.cache_clear()
    ip = "2001:0db8::1"
    first = _canonical_source_ip(ip)
    second = _canonical_source_ip(ip)
    assert first == second == "2001:db8::1"
    info = _canonical_source_ip.cache_info()
    assert info.misses == 1
    assert info.hits == 1
    assert info.currsize == 1
    assert info.maxsize == 4096


def test_cache_keeps_distinct_hosts_distinct():
    _canonical_source_ip.cache_clear()
    assert _canonical_source_ip("198.51.100.7") != _canonical_source_ip("198.51.100.8")
    assert _canonical_source_ip.cache_info().currsize == 2


def _failure_ip_index(ip_address):
    """Call the production failure-budget index builder with a stub crypto."""
    stub = SimpleNamespace(
        crypto=SimpleNamespace(
            blind_index=lambda value, field: f"{field}:{value}",
        )
    )
    return LoginMixin._failure_ip_index(stub, ip_address)


def test_rotated_malformed_sources_share_one_failure_bucket():
    # A client behind a trusted proxy can vary the textual spelling of an
    # unparseable XFF entry at will. Every such spelling must land on the one
    # shared sentinel, both in the canonical principal and in the blind index
    # that keys the per-(user, IP) and global credential-stuffing budgets.
    # The login failure bucket reuses the rate limiter's invalid-IP sentinel.
    junk_sources = (
        "not-an-ip",
        "not-an-ip ",
        "junk-1",
        "junk-2",
        "garbage\x01",
        "x" * 5000,
    )
    assert {_canonical_source_ip(ip) for ip in junk_sources} == {
        INVALID_IP_PRINCIPAL
    }
    assert {_failure_ip_index(ip) for ip in junk_sources} == {
        f"ip_address:{INVALID_IP_PRINCIPAL}"
    }


def test_distinct_valid_sources_keep_separate_failure_buckets():
    valid_sources = ("198.51.100.7", "198.51.100.8", "2001:db8::1")
    assert len({_canonical_source_ip(ip) for ip in valid_sources}) == len(valid_sources)
    assert len({_failure_ip_index(ip) for ip in valid_sources}) == len(valid_sources)
    assert _failure_ip_index("198.51.100.7") != f"ip_address:{INVALID_IP_PRINCIPAL}"
