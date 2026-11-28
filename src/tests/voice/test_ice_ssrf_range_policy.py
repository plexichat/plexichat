"""SEC-218: ICE candidate address ranges come from the central SSRF gate.

``ICECandidateValidator._validate_address`` used to reimplement the non-public
policy with raw ``ipaddress`` predicates (loopback/multicast/link-local/
unspecified). That admitted RFC 6598 CGNAT, NAT64 transition addresses,
deprecated IPv6 site-local and IPv4-mapped equivalents of all of them. Every
range decision now goes through ``URLValidator.is_private_ip``, and the gate
refuses candidates when that policy cannot be loaded.
"""

import inspect

import pytest

from src.core.voice.signaling.exceptions import ICECandidateError
from src.core.voice.signaling.ice import ICECandidateValidator


def _candidate(address: str) -> dict:
    return {
        "foundation": "1",
        "component": 1,
        "transport": "udp",
        "priority": 2130706431,
        "address": address,
        "port": 54321,
        "type": "host",
    }


# Ranges the old raw-predicate check let through but the central gate rejects.
BYPASS_RANGES = [
    "100.64.0.1",  # RFC 6598 CGNAT
    "100.127.255.254",  # CGNAT upper edge
    "::ffff:100.64.0.1",  # IPv4-mapped CGNAT
    "64:ff9b::a00:1",  # NAT64 embedding a private IPv4
    "64:ff9b::7f00:1",  # NAT64 embedding loopback
    "fec0::1",  # deprecated IPv6 site-local (fec0::/10)
    "fec1:1234::1",  # site-local beyond the first /16
    "10.0.0.1",  # RFC1918 private
    "172.16.0.1",
    "192.168.1.100",
    "240.0.0.1",  # reserved
    "127.0.0.1",  # loopback (previously blocked, still blocked)
    "169.254.169.254",  # link-local metadata (previously blocked, still blocked)
]


@pytest.mark.parametrize("address", BYPASS_RANGES)
def test_non_public_ice_candidate_rejected(address):
    with pytest.raises(ICECandidateError):
        ICECandidateValidator().validate(_candidate(address))


PUBLIC_ADDRESSES = [
    "8.8.8.8",
    "1.1.1.1",
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
]


@pytest.mark.parametrize("address", PUBLIC_ADDRESSES)
def test_public_ice_candidate_accepted(address):
    ICECandidateValidator().validate(_candidate(address))


def test_unavailable_policy_fails_closed(monkeypatch):
    import src.utils.security as security

    class BrokenValidator:
        def __init__(self):
            raise RuntimeError("policy unavailable")

    monkeypatch.setattr(security, "URLValidator", BrokenValidator)
    with pytest.raises(ICECandidateError):
        ICECandidateValidator().validate(_candidate("8.8.8.8"))


def test_range_policy_is_delegated_not_reimplemented():
    source = inspect.getsource(ICECandidateValidator._validate_address)
    code = "\n".join(
        line for line in source.splitlines()
        if not line.lstrip().startswith("#")
    )
    for predicate in (
        "is_loopback",
        "is_multicast",
        "is_link_local",
        "is_unspecified",
        "is_global",
        "is_reserved",
    ):
        assert predicate not in code
    # The only range predicate left is the central gate's decision method.
    assert code.count("is_private_ip") == 1
    assert "is_private_ip" in source
