"""Handshake flood buckets must fold unparseable caller IPs onto one principal.

The pre-upgrade handshake flood guard keyed its sliding window on the raw
``websocket.client.host`` string. Behind a trusted proxy that value is the
caller-controlled X-Forwarded-For spelling: rotating junk values minted a fresh
flood budget (and a fresh entry in the bounded tracked-peer map) per request,
while respelling one valid address split its budget. The peer key now goes
through ``canonical_rate_limit_ip``: unparseable text folds onto the shared
``UNKNOWN_IP_PRINCIPAL`` sentinel and valid spellings of one host collapse, but
distinct valid addresses stay in separate buckets.
"""

from types import SimpleNamespace

import pytest

import utils.config as config
from src.api.websocket import handshake as hs
from src.api.websocket.handshake import (
    HANDSHAKE_THROTTLE_CLOSE_CODE,
    HandshakeRejected,
    validate_handshake,
)
from src.core.auth.rate_limit_ip_principal import UNKNOWN_IP_PRINCIPAL

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _WS:
    """Minimal websocket: headers/query are empty, client.host is caller text."""

    def __init__(self, host):
        self.headers = {}
        self.query_params = {}
        self.client = SimpleNamespace(host=host)


def _config(limit=2):
    def get(key, default=None):
        if key == "websocket":
            return {"handshake_rate_limit_per_minute": limit}
        if key == "api":
            return {"cors_origins": []}
        return default

    return get


@pytest.fixture(autouse=True)
def _clean_handshake_state(monkeypatch):
    hs.reset_handshake_state()
    monkeypatch.setattr(config, "get", _config())
    yield
    hs.reset_handshake_state()


def test_rotated_unparseable_sources_share_one_flood_budget():
    """Junk XFF spellings all land in the single UNKNOWN bucket."""
    junk = ("junk-A", "junk-B", "<script>", "1.2.3.4.5", "not-an-ip")
    for value in junk:
        assert hs._peer_key(_WS(value)) == UNKNOWN_IP_PRINCIPAL

    # Ceiling is 2: three rotated junk sources must be refused on the third
    # attempt. They draw from ONE shared budget, not a fresh one each.
    validate_handshake(_WS("junk-1"))
    validate_handshake(_WS("junk-2"))
    with pytest.raises(HandshakeRejected) as exc:
        validate_handshake(_WS("junk-3"))
    assert exc.value.close_code == HANDSHAKE_THROTTLE_CLOSE_CODE


def test_rotated_junk_does_not_inflate_distinct_tracked_peers():
    """The bounded tracked-peer map keeps one key under junk rotation."""
    limiter = hs._HandshakeRateLimiter()
    for i in range(25):
        limiter.allow(hs._peer_key(_WS("attacker-junk-%d" % i)), 50, 100.0)
    assert set(limiter._events) == {UNKNOWN_IP_PRINCIPAL}

    # Genuinely distinct valid addresses still create their own entries.
    limiter.allow(hs._peer_key(_WS("198.51.100.1")), 50, 100.0)
    limiter.allow(hs._peer_key(_WS("198.51.100.2")), 50, 100.0)
    assert set(limiter._events) == {
        UNKNOWN_IP_PRINCIPAL,
        "198.51.100.1",
        "198.51.100.2",
    }


def test_distinct_valid_ips_keep_separate_budgets():
    assert hs._peer_key(_WS("198.51.100.1")) != hs._peer_key(_WS("198.51.100.2"))

    validate_handshake(_WS("198.51.100.1"))
    validate_handshake(_WS("198.51.100.1"))
    with pytest.raises(HandshakeRejected):
        validate_handshake(_WS("198.51.100.1"))
    # A different host still has its own full budget.
    validate_handshake(_WS("198.51.100.2"))
    validate_handshake(_WS("198.51.100.2"))


def test_valid_spellings_of_one_host_share_one_budget():
    assert hs._peer_key(_WS("198.51.100.7")) == hs._peer_key(
        _WS("::ffff:198.51.100.7")
    )
    validate_handshake(_WS("198.51.100.7"))
    validate_handshake(_WS("::ffff:198.51.100.7"))
    with pytest.raises(HandshakeRejected):
        validate_handshake(_WS("198.51.100.7"))
