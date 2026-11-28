"""Regression: the admin login throttle folds equivalent IP spellings.

``_check_rate_limit`` used to interpolate the proxy-resolved client IP verbatim
into ``admin_login:{ip}``. A caller behind a trusted proxy controls the
X-Forwarded-For spelling, so case / zero-compression / IPv4-mapped / whitespace
variants of one host each minted a fresh guess budget. Every spelling must
fold through the shared canonical IP principal before reaching the key.
"""

import pytest

from src.core.admin.auth.helpers import _check_rate_limit

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _recorded_keys(monkeypatch):
    keys = []

    def fake_check_rate_limit(key, limit, window_seconds):
        keys.append(key)
        return (True, limit)

    monkeypatch.setattr("src.core.database.check_rate_limit", fake_check_rate_limit)
    return keys


def test_ipv4_mapped_and_whitespace_spellings_share_one_bucket(monkeypatch):
    keys = _recorded_keys(monkeypatch)
    for spelling in (
        "198.51.100.7",
        " 198.51.100.7 ",
        "::ffff:198.51.100.7",
        "::FFFF:198.51.100.7",
    ):
        ok, _wait = _check_rate_limit(spelling)
        assert ok is True
    assert len(keys) == 4
    assert len(set(keys)) == 1
    assert keys[0] == "admin_login:198.51.100.7"


def test_ipv6_case_and_zero_compression_share_one_bucket(monkeypatch):
    keys = _recorded_keys(monkeypatch)
    for spelling in (
        "2001:0db8::1",
        "2001:DB8::1",
        "  2001:db8:0:0:0:0:0:1  ",
    ):
        _check_rate_limit(spelling)
    assert len(set(keys)) == 1
    assert keys[0] == "admin_login:2001:db8::1"


def test_blank_and_missing_ip_use_one_shared_sentinel(monkeypatch):
    keys = _recorded_keys(monkeypatch)
    for spelling in ("", "   ", None):
        _check_rate_limit(spelling)
    assert len(keys) == 3
    assert len(set(keys)) == 1
    assert keys[0] == "admin_login:unknown"


def test_distinct_hosts_still_get_distinct_buckets(monkeypatch):
    keys = _recorded_keys(monkeypatch)
    _check_rate_limit("198.51.100.7")
    _check_rate_limit("198.51.100.8")
    assert keys == ["admin_login:198.51.100.7", "admin_login:198.51.100.8"]
