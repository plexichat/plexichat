"""Malformed XFF must not unlock the CF-Connecting-IP fallback.

``get_client_ip`` consults ``CF-Connecting-IP`` only as a fallback when
``X-Forwarded-For`` identified no untrusted hop. That fallback used to fire
for *any* reason ``client_ip`` stayed unset -- including when XFF contained
only malformed entries. A trusted peer does not necessarily sanitise
``CF-Connecting-IP`` (nginx/HAProxy/Envoy pass it through untouched; only a
Cloudflare-style edge overwrites it), so a client behind such a proxy could
send an invalid XFF hop plus a forged CF-Connecting-IP and choose its own
rate-limit / ban / audit key.

The documented trust boundary is narrower: CF-Connecting-IP is authoritative
only when XFF carried a chain of *valid* trusted-proxy hops. These tests pin
that boundary and are non-vacuous -- a naive resolver (and the pre-fix
resolver) is shown to be subvertible by the exact same header chain.

Run with::

    pytest src/tests/security/test_trusted_resolver_malformed_xff_cf_fallback.py -q -n 0
"""

from __future__ import annotations

import pytest

import utils.config as config
from src.core.ratelimit.manager.principals import normalise_ip_address
from src.utils.net import get_client_ip

pytestmark = pytest.mark.security

ATTACKER = "6.6.6.6"
REAL_CLIENT = "198.51.100.42"
TRUSTED_PROXY = "10.0.0.1"


def _fake_config(monkeypatch, trusted):
    def fake_get(key, default=None):
        if key == "api":
            return {"trusted_proxies": trusted}
        return default if default is not None else {}

    monkeypatch.setattr(config, "get", fake_get)


def _scope(peer, headers):
    return {"client": (peer, 4000) if peer else None, "headers": list(headers)}


@pytest.mark.parametrize(
    "xff",
    [
        b"garbage",
        b"not-an-ip, also-not-an-ip",
        b"6.6.6.6\xff",  # non-UTF-8 byte, latin-1 decoding must not crash
        f"{ATTACKER}, garbage, 10.0.0.9".encode(),
    ],
)
def test_malformed_xff_cannot_unlock_cf_fallback(monkeypatch, xff):
    """A malformed hop keeps the key on the trusted peer, not the forged CF IP."""
    _fake_config(monkeypatch, ["10.0.0.0/8"])
    scope = _scope(
        TRUSTED_PROXY,
        [
            (b"x-forwarded-for", xff),
            (b"cf-connecting-ip", ATTACKER.encode()),
        ],
    )

    raw = get_client_ip(scope)
    assert raw == TRUSTED_PROXY
    assert normalise_ip_address(raw) != ATTACKER


def test_negative_control_naive_fallback_would_be_spoofed(monkeypatch):
    """Non-vacuity: a fallback keyed on 'no usable XFF hop' picks the forgery."""
    _fake_config(monkeypatch, ["10.0.0.0/8"])
    scope = _scope(
        TRUSTED_PROXY,
        [
            (b"x-forwarded-for", b"garbage"),
            (b"cf-connecting-ip", ATTACKER.encode()),
        ],
    )

    def naive(s):
        parts = [
            p.strip()
            for k, v in s["headers"]
            if k == b"x-forwarded-for"
            for p in v.decode("latin-1").split(",")
            if p.strip()
        ]
        for candidate in reversed(parts):
            try:
                __import__("ipaddress").ip_address(candidate)
                return candidate  # first parseable hop, like the old walk
            except ValueError:
                continue
        for k, v in s["headers"]:
            if k == b"cf-connecting-ip":
                return v.decode("latin-1")  # the vulnerable fallback
        return s["client"][0]

    assert naive(scope) == ATTACKER  # the regression this guard catches
    assert get_client_ip(scope) == TRUSTED_PROXY  # current, correct behaviour


def test_valid_trusted_xff_chain_still_allows_cf_fallback(monkeypatch):
    """The legitimate Cloudflare-style path is preserved by the hardening."""
    _fake_config(monkeypatch, ["10.0.0.0/8"])
    scope = _scope(
        TRUSTED_PROXY,
        [
            (b"x-forwarded-for", b"10.0.0.9"),
            (b"cf-connecting-ip", REAL_CLIENT.encode()),
        ],
    )

    raw = get_client_ip(scope)
    assert raw == REAL_CLIENT
    assert normalise_ip_address(raw) == REAL_CLIENT


def test_untrusted_peer_still_ignores_malformed_xff_and_cf(monkeypatch):
    """The trusted-peer gate is unchanged: a direct client cannot spoof either."""
    _fake_config(monkeypatch, [])
    scope = _scope(
        "203.0.113.9",
        [
            (b"x-forwarded-for", b"garbage"),
            (b"cf-connecting-ip", ATTACKER.encode()),
        ],
    )

    assert get_client_ip(scope) == "203.0.113.9"
