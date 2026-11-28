"""Regression: invite-redeem guess buckets key on a canonical IP principal.

``_invite_redeem_guess_key`` used to fold the proxy-resolved client address
through ``canonicalize_ip_address``, which returns *unparseable* text verbatim
(stripped). A caller behind a trusted proxy controls the X-Forwarded-For
spelling, so junk values such as ``junk-A``, ``junk-B``, ... each produced a
distinct ``invites:redeem-guess:ip:<junk>:user:<id>`` bucket: an unlimited
invite-code guessing budget from one host. Route the key through
``canonical_rate_limit_ip`` instead: parseable spellings of one host still
collapse together, missing/unparseable sources share a single sentinel bucket,
and genuinely distinct hosts keep distinct buckets.
"""

from __future__ import annotations

import inspect

import pytest

from src.api.routes.channels import invites as invites_route
from src.core.auth.rate_limit_ip_principal import (
    UNKNOWN_IP_PRINCIPAL,
    canonical_rate_limit_ip,
)

pytestmark = [pytest.mark.unit, pytest.mark.security]

# (canonical principal, equivalent caller-controlled spellings)
_SPELLINGS = (
    (
        "2001:db8::1",
        (
            "2001:db8::1",
            "2001:0DB8:0000:0000:0000:0000:0000:0001",
            "2001:db8:0:0:0:0:0:1",
            "  2001:db8::1  ",
        ),
    ),
    (
        "192.0.2.10",
        ("192.0.2.10", "::ffff:192.0.2.10", " 192.0.2.10 "),
    ),
    ("fe80::1", ("fe80::1", "FE80::1", "fe80::1%eth0")),
)

# Missing/blank and hostile unparseable text must all land in ONE bucket.
_UNTRUSTABLE = (
    None,
    "",
    "   ",
    "junk-A",
    "junk-B",
    "not-an-ip",
    "999.999.999.999",
    "2001:db8::zz",
)

_DISTINCT_HOSTS = ("192.0.2.10", "192.0.2.11", "2001:db8::1")


def _key(ip, user_id: int = 111) -> str:
    return invites_route._invite_redeem_guess_key(user_id, ip)


def test_equivalent_spellings_share_one_guess_bucket():
    for canonical, spellings in _SPELLINGS:
        assert {canonical_rate_limit_ip(ip) for ip in spellings} == {canonical}
        keys = {_key(ip) for ip in spellings}
        assert keys == {f"invites:redeem-guess:ip:{canonical}:user:111"}, (
            canonical,
            spellings,
            keys,
        )


def test_missing_and_unparseable_sources_share_one_sentinel_bucket():
    keys = {_key(ip) for ip in _UNTRUSTABLE}
    assert keys == {
        f"invites:redeem-guess:ip:{UNKNOWN_IP_PRINCIPAL}:user:111"
    }
    sentinel_key = next(iter(keys))
    for ip in _UNTRUSTABLE:
        if isinstance(ip, str) and ip.strip():
            # No caller-chosen junk text survives into the bucket key.
            assert ip.strip() not in sentinel_key


def test_distinct_hosts_and_users_keep_distinct_buckets():
    host_keys = {_key(ip) for ip in _DISTINCT_HOSTS}
    assert len(host_keys) == len(_DISTINCT_HOSTS)
    assert _key("192.0.2.10", 111) != _key("192.0.2.10", 222)
    for ip in _DISTINCT_HOSTS:
        assert canonical_rate_limit_ip(ip) != UNKNOWN_IP_PRINCIPAL


def test_helper_uses_the_shared_rate_limit_principal():
    """Guard the helper from drifting back to the lower-level canonicalizer."""
    src = inspect.getsource(invites_route._invite_redeem_guess_key)
    assert "canonical_rate_limit_ip(ip_address)" in src
    assert "canonicalize_ip_address" not in src
