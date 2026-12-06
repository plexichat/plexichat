"""Handshake flood buckets must key on the canonical client IP.

The pre-upgrade handshake flood limiter caps socket upgrades per peer. A
dual-stack host can present its address as dotted-quad or as an IPv4-mapped
IPv6 literal, and an IPv6 peer can carry a zone id; without canonicalization
one host gets a fresh budget per spelling and evades the ceiling.
"""

from types import SimpleNamespace

import pytest

import utils.config as config
from src.api.websocket import handshake as hs
from src.api.websocket.handshake import HandshakeRejected, validate_handshake


class _WS:
    def __init__(self, host):
        self.headers = {}
        self.query_params = {}
        self.client = SimpleNamespace(host=host)


def _config():
    allowed = {"cors_origins": []}

    def get(key, default=None):
        if key == "websocket":
            return {"handshake_rate_limit_per_minute": 2}
        if key == "api":
            return allowed
        return default

    return get


@pytest.fixture(autouse=True)
def _clean_handshake_state():
    hs.reset_handshake_state()
    yield
    hs.reset_handshake_state()


def test_ipv4_mapped_ipv6_shares_handshake_flood_bucket(monkeypatch):
    monkeypatch.setattr(config, "get", _config())
    validate_handshake(_WS("198.51.100.7"))
    validate_handshake(_WS("::ffff:198.51.100.7"))
    with pytest.raises(HandshakeRejected):
        validate_handshake(_WS("198.51.100.7"))


def test_ipv6_zone_id_shares_handshake_flood_bucket(monkeypatch):
    monkeypatch.setattr(config, "get", _config())
    validate_handshake(_WS("fe80::1%eth0"))
    validate_handshake(_WS("fe80::1"))
    with pytest.raises(HandshakeRejected):
        validate_handshake(_WS("fe80::1%eth1"))


def test_distinct_peers_still_get_separate_buckets(monkeypatch):
    monkeypatch.setattr(config, "get", _config())
    validate_handshake(_WS("198.51.100.1"))
    validate_handshake(_WS("198.51.100.1"))
    validate_handshake(_WS("198.51.100.2"))  # different peer, own budget
    with pytest.raises(HandshakeRejected):
        validate_handshake(_WS("198.51.100.1"))  # first peer is now full
