"""SEC-187: embed URL validation delegates every IP-range decision to the
central URLValidator and fails closed when that gate is unavailable.

The removed ``except ImportError`` fallback reimplemented the range policy
with raw ``ipaddress`` predicates. Those miss RFC 6598 CGNAT (100.64.0.0/10),
IPv4-mapped equivalents (::ffff:100.64.0.1) and NAT64 (64:ff9b::/96), so
``https://100.64.0.1/x`` passed the embed/link-preview gate while the central
validator rejects it. Public hosts still pass when the gate is available.
"""

import builtins
import inspect

import pytest

from src.core.embeds.exceptions import InvalidUrlError
from src.core.embeds import validator as _validator_pkg
from src.core.embeds.validator.url_validation import validate_url


BYPASS_RANGES = [
    "https://100.64.0.1/x",             # RFC 6598 CGNAT (low end)
    "https://100.127.255.254/x",        # RFC 6598 CGNAT (high end)
    "https://[::ffff:100.64.0.1]/x",    # IPv4-mapped CGNAT
    "https://[64:ff9b::100.64.0.1]/x",  # NAT64 embedding a CGNAT address
    "https://[fec0::1]/x",              # deprecated IPv6 site-local
]


@pytest.fixture
def central_validator_unavailable(monkeypatch):
    real_import = builtins.__import__

    def _blocked(name, *args, **kwargs):
        if name == "src.utils.security" or name.startswith("src.utils.security."):
            raise ImportError("simulated unavailable central validator")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _blocked)


def test_no_handrolled_range_policy_remains():
    source = inspect.getsource(_validator_pkg.url_validation)
    assert "import ipaddress" not in source
    for predicate in (
        "is_private",
        "is_global",
        "is_loopback",
        "is_link_local",
        "is_reserved",
    ):
        assert f".{predicate}" not in source
    assert "from src.utils.security import URLValidator" in source


@pytest.mark.parametrize("url", BYPASS_RANGES)
def test_bypass_ranges_failed_closed_when_validator_unavailable(
    central_validator_unavailable, url
):
    with pytest.raises(InvalidUrlError):
        validate_url(url, "url")


def test_known_private_literal_rejected_when_validator_unavailable(
    central_validator_unavailable,
):
    with pytest.raises(InvalidUrlError):
        validate_url("https://10.0.0.1/x", "url")


def test_validator_rejection_propagates(monkeypatch):
    import src.utils.security as sec

    def _reject(self, value):
        raise ValueError("forbidden range")

    monkeypatch.setattr(sec.URLValidator, "validate_url_for_request", _reject)
    with pytest.raises(InvalidUrlError, match="SSRF"):
        validate_url("https://example.com/x", "url")


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/a",
        "https://cdn.example.org:8443/img.png",
        "http://public.example.net/x",
    ],
)
def test_legitimate_public_addresses_allowed(monkeypatch, url):
    import src.utils.security as sec

    def _approve(self, value):
        return ("host", "8.8.8.8")

    monkeypatch.setattr(sec.URLValidator, "validate_url_for_request", _approve)
    assert validate_url(url, "url") == url
