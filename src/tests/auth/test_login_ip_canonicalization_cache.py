"""Regression: login source-IP canonicalization is hoisted across derivations.

A single login derives the canonical source IP from the same presented address
several times (global budget check, global failure record, per-user throttle,
failed-login bookkeeping). Canonicalization is a pure function of that address,
so the repeated derivations reuse one bounded cached value instead of re-parsing
it. This test pins both the unchanged output and the reuse.
"""

import pytest

from src.core.auth.managers.session.login import _canonical_source_ip

pytestmark = pytest.mark.unit


def test_canonicalization_output_is_unchanged():
    assert _canonical_source_ip("::ffff:198.51.100.7") == "198.51.100.7"
    assert _canonical_source_ip("2001:0db8::1") == "2001:db8::1"
    assert _canonical_source_ip("fe80::1%eth0") == "fe80::1"
    assert _canonical_source_ip(" 192.0.2.9 ") == "192.0.2.9"
    assert _canonical_source_ip("not-an-ip") == "not-an-ip"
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
    assert _canonical_source_ip("198.51.100.7") != _canonical_source_ip(
        "198.51.100.8"
    )
    assert _canonical_source_ip.cache_info().currsize == 2
