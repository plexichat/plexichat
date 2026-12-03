"""API access-token network scope must be evaluated on the canonical host.

The IP presented to token verification is frequently a proxy-supplied
X-Forwarded-For value, whose textual spelling a client behind a trusted proxy
controls.  Presenting an IPv4 address in IPv4-mapped IPv6 form
(``::ffff:203.0.113.5``) made the scope matcher treat it as an IPv6 host, so
it satisfied an IPv6-only scope such as ``::/0`` and bypassed the intended
network restriction.
"""

from __future__ import annotations

import pytest

import src.core.auth.managers.api_token as api_token_mod
from src.core.auth._lazy import _get_auth_manager

pytestmark = [pytest.mark.auth, pytest.mark.security]

_IP_V4 = "203.0.113.5"
_IP_V4_MAPPED = "::ffff:203.0.113.5"
_IP_V4_ALLOWED = "198.51.100.7"
_IP_V4_ALLOWED_MAPPED = "::ffff:198.51.100.7"
_IP_V6_ALLOWED = "2001:db8::9"
_UA = "scope-canonicalization/1.0"


@pytest.fixture(autouse=True)
def _isolate_verify_cache():
    api_token_mod._invalidate_api_token_verify_cache()
    yield
    api_token_mod._invalidate_api_token_verify_cache()


def _manager():
    return _get_auth_manager().get_instance()


def test_mapped_ipv4_does_not_satisfy_ipv6_only_scope(auth_manager):
    mgr = _manager()
    token = mgr.create_api_access_token(
        "scope-v6-only", created_by=1, scope_mode="enforce"
    )
    mgr.add_api_access_token_scope(token.id, "cidr", "::/0", 1)

    # A genuine IPv6 client is still allowed by the IPv6-only scope.
    assert (
        mgr.verify_api_access_token(
            token.token, ip_address=_IP_V6_ALLOWED, user_agent=_UA
        )
        is True
    )
    # An IPv4 client, plain or in mapped spelling, must not match ::/0.
    assert (
        mgr.verify_api_access_token(
            token.token, ip_address=_IP_V4_MAPPED, user_agent=_UA
        )
        is False
    ), "mapped IPv4 spelling bypassed the IPv6-only network scope"
    assert (
        mgr.verify_api_access_token(token.token, ip_address=_IP_V4, user_agent=_UA)
        is False
    )


def test_mapped_ipv4_still_matches_its_ipv4_scope(auth_manager):
    mgr = _manager()
    token = mgr.create_api_access_token("scope-v4", created_by=1, scope_mode="enforce")
    mgr.add_api_access_token_scope(token.id, "cidr", "198.51.100.0/24", 1)

    assert (
        mgr.verify_api_access_token(
            token.token, ip_address=_IP_V4_ALLOWED, user_agent=_UA
        )
        is True
    )
    # Both spellings name the same host, so both must decide identically.
    assert (
        mgr.verify_api_access_token(
            token.token, ip_address=_IP_V4_ALLOWED_MAPPED, user_agent=_UA
        )
        is True
    ), "mapped IPv4 spelling was wrongly denied its IPv4 scope"
    assert (
        mgr.verify_api_access_token(token.token, ip_address=_IP_V4, user_agent=_UA)
        is False
    )
