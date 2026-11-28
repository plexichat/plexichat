"""SEC-133: the stored-profile URL guard must use the central SSRF IP policy.

``_is_internal_address`` used to rely on the raw ``ipaddress`` predicates
(``is_private``/``is_loopback``/``is_link_local``/``is_reserved``/
``is_unspecified``). On current Python releases those predicates do not flag
deprecated IPv6 site-local space (``fec0::/10``), RFC 6598 CGNAT
(``100.64.0.0/10``) or its IPv4-mapped form, so a stored banner/social link to
such an address passed the guard even though the central ``URLValidator``
refuses it. This regression pins the guard to the shared policy without adding
any DNS resolution, and keeps ordinary public links working.
"""

from __future__ import annotations

import pytest

from src.core.profiles.manager import _validate_profile_url
from src.core.security.errors import OutboundUrlRejected
from src.core.security.hardening import HardeningViolation

pytestmark = [pytest.mark.security, pytest.mark.unit]


# Addresses the central SSRF gate treats as non-public but the old hand-rolled
# guard let through. ``fec0::/10`` is non-global site-local space; CGNAT and its
# IPv4-mapped spelling route only inside carrier/internal infrastructure.
BYPASSES = [
    "https://[fec0::1]/banner.png",
    "https://[feff::1]/banner.png",
    "https://100.64.0.1/banner.png",
    "https://[::ffff:100.64.0.1]/banner.png",
]

# Ordinary public targets must remain storable. Use literals for a resolver-
# independent assertion, plus a normal public hostname.
LEGITIMATE = [
    "https://8.8.8.8/banner.png",
    "https://[2606:4700::1111]/banner.png",
    "https://cdn.example.com/banner.png",
]


@pytest.mark.parametrize("url", BYPASSES)
def test_profile_guard_rejects_ranges_the_central_gate_blocks(url):
    with pytest.raises((OutboundUrlRejected, HardeningViolation)):
        _validate_profile_url(url, "banner_url")


@pytest.mark.parametrize("url", LEGITIMATE)
def test_profile_guard_still_allows_public_urls(url):
    assert _validate_profile_url(url, "banner_url") == url
