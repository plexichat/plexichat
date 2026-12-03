"""Rotated forwarding-header spellings must not mint fresh admin-login buckets.

``admin_login:<ip>`` is the per-source throttle on admin password guessing.
The trusted-proxy resolver ``get_client_ip`` deliberately returns the *wire*
spelling of an X-Forwarded-For hop verbatim; it does not canonicalize. A caller
behind a trusted proxy can therefore rotate equivalent spellings of one host
(IPv6 expanded/compressed/upper-case) and receive a fresh 5-attempt bucket for
each spelling, multiplying its guesses. The account-scoped password budget is
defence in depth; the per-IP bucket must still collapse one host to one key.

Non-vacuity: the test first proves the rotated headers really do produce
different raw resolver outputs, then drives the real admin limiter with those
values and asserts they all land in ONE bucket. On the unfixed tree the keys
differ and the assertion fails.

Run with::

    pytest src/tests/security/test_admin_login_ip_spelling_bucket_rotation.py -q -n 0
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
        "method": "POST",
        "path": "/admin/login",
        "headers": [(b"x-forwarded-for", spelling.encode("ascii"))],
        "client": (TRUSTED_PROXY, 4000),
        "scheme": "http",
        "server": ("testserver", 80),
    }


def test_rotated_xff_spellings_share_one_admin_login_bucket(monkeypatch) -> None:
    from src.core.admin.auth.helpers import _check_rate_limit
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
    # identity the limiter used to receive; it is not the same string.
    assert len(set(resolved)) == len(SPELLINGS), resolved

    captured: list[str] = []

    def fake_check_rate_limit(key, *args, **kwargs):
        captured.append(key)
        raise _Stop()

    # helpers.py imports check_rate_limit inside _check_rate_limit(), so
    # patching the module attribute intercepts the real limiter call.
    monkeypatch.setattr("src.core.database.check_rate_limit", fake_check_rate_limit)

    for ip in resolved:
        with pytest.raises(_Stop):
            _check_rate_limit(ip, 5, 300, 900)

    assert len(set(captured)) == 1, (
        f"rotated XFF spellings minted {len(set(captured))} admin-login buckets "
        f"for one host: {captured}"
    )
