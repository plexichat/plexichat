"""SEC-163: the stash link-preview host gate must use the central SSRF policy.

``_is_public_http_host`` used the raw ``ipaddress.is_global`` predicate.
That predicate reports deprecated IPv6 site-local space (``fec0::/10``) and
NAT64 transition addresses (``64:ff9b::/96``) as global, so a stash link
item pointing at one of those hosts passed the server-side authority check
and reached the link-preview renderer as a "public" target. The range
decision now delegates to the central ``URLValidator.is_private_ip`` gate
(through ``reject_forbidden_ip_literal``); this pins the bypass ranges and
keeps ordinary public links working.
"""

from __future__ import annotations

import pytest

from src.core.suite.stash._shared import StashValidationError
from src.core.suite.stash.stash_manager_base import (
    StashManagerBase,
    _is_public_http_host,
)

pytestmark = [pytest.mark.security, pytest.mark.unit]


# Non-public ranges the raw predicate accepted (site-local, NAT64), plus
# CGNAT / IPv4-mapped spellings that the central gate also refuses.
BYPASSES = [
    "fec0::1",
    "feff::1",
    "64:ff9b::7f00:1",
    "100.64.0.1",
    "::ffff:100.64.0.1",
    "::ffff:127.0.0.1",
]

# Ordinary public targets must remain allowed by the gate.
LEGITIMATE = [
    "8.8.8.8",
    "2606:4700::1111",
    "::ffff:8.8.8.8",
    "cdn.example.com",
]


def _link_url(host: str) -> str:
    authority = f"[{host}]" if ":" in host else host
    return f"https://{authority}/thumb"


@pytest.mark.parametrize("host", BYPASSES)
def test_host_gate_rejects_ranges_the_central_gate_blocks(host):
    assert _is_public_http_host(host) is False


@pytest.mark.parametrize("host", LEGITIMATE)
def test_host_gate_still_allows_public_hosts(host):
    assert _is_public_http_host(host) is True


@pytest.mark.parametrize("host", BYPASSES)
def test_link_metadata_rejects_bypass_ranges_at_the_ssrf_boundary(host):
    with pytest.raises(StashValidationError):
        StashManagerBase._validate_link_metadata("link", {"url": _link_url(host)})


def test_link_metadata_still_allows_public_urls():
    for host in LEGITIMATE:
        StashManagerBase._validate_link_metadata("link", {"url": _link_url(host)})
