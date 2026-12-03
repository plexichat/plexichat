"""Rotated forwarding-header spellings must not mint fresh token-verify buckets.

``token_verify:<ip>`` is the only shared throttle on online token guessing:
every candidate credential presented from a source spends one slot there before
any cache or DB lookup.  Unlike every other security-relevant IP key in the
codebase (login failure budget, ban index, invite/share/download guess caps,
the core limiter's IP principal), that key interpolated the *raw* string
returned by the trusted-proxy resolver.

``get_client_ip`` deliberately hands back the wire spelling of an X-Forwarded-
For hop verbatim; it does not canonicalize.  A caller behind a trusted proxy can
therefore rotate equivalent spellings of one host (IPv6 expanded/compressed/
upper-case, IPv4-mapped IPv4, zone ids) and receive a brand-new 5/minute bucket
for each spelling, defeating the throttle from a single source.

Non-vacuity: the test first proves the rotated headers really do produce
different raw resolver outputs, then drives the real verifier with those values
and asserts they all land in ONE bucket.  On the unfixed tree the keys differ
and the assertion fails.

Run with::

    pytest src/tests/security/test_token_verify_ip_spelling_bucket_rotation.py -q -n 0
"""

from __future__ import annotations

import pytest

import utils.config as config

pytestmark = pytest.mark.security

TRUSTED_PROXY = "10.0.0.1"

# Three wire spellings of ONE host (2001:db8::1). All are accepted by
# ``ipaddress`` and all canonicalize to the same address.
SPELLINGS = (
    "2001:db8::1",
    "2001:0db8::1",
    "2001:DB8:0:0:0:0:0:1",
)


class _Stop(Exception):
    """Raised by the stub limiter once the bucket key has been captured."""


def _scope(spelling: str) -> dict:
    return {
        "type": "http",
        "method": "GET",
        "path": "/api/v1/test",
        "headers": [(b"x-forwarded-for", spelling.encode("ascii"))],
        "client": (TRUSTED_PROXY, 4000),
        "scheme": "http",
        "server": ("testserver", 80),
    }


def test_rotated_xff_spellings_share_one_token_verify_bucket(monkeypatch) -> None:
    from src.core.auth.managers.session.verification import VerificationMixin
    from src.utils.net import get_client_ip

    monkeypatch.setattr(
        config,
        "get",
        lambda key, default=None: (
            {"trusted_proxies": ["10.0.0.0/8"]}
            if key == "api"
            else (default if default is not None else {})
        ),
    )

    resolved = [get_client_ip(_scope(spelling)) for spelling in SPELLINGS]
    # Non-vacuity: the hostile header rotation genuinely changes the raw
    # identity the verifier used to receive; it is not the same string.
    assert len(set(resolved)) == len(SPELLINGS), resolved

    captured: list[str] = []

    def fake_check_rate_limit(key, limit, window_seconds):
        captured.append(key)
        raise _Stop()

    # verification.py imports the helper inside verify_token(), so patching the
    # module attribute intercepts the real limiter call.
    monkeypatch.setattr(
        "src.core.database.cache.check_rate_limit", fake_check_rate_limit
    )

    verifier = object.__new__(VerificationMixin)
    verifier._config = {"security": {"token_verify_rate_limit": 5}}

    for ip in resolved:
        with pytest.raises(_Stop):
            verifier.verify_token("dummy-token", ip_address=ip)

    assert len(set(captured)) == 1, (
        f"rotated XFF spellings minted {len(set(captured))} token-verify buckets "
        f"for one host: {captured}"
    )
