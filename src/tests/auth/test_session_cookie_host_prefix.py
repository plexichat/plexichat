"""``__Host-`` prefix for the session credential cookie.

The session cookie is the long-lived browser credential.  A merely
host-only cookie without the ``__Host-`` prefix can still be shadowed by a
Domain-scoped cookie planted by a sibling subdomain (cookie tossing), and
the server would then read the attacker's value first.  The prefix is
enforced by the browser itself: a ``__Host-`` cookie must be ``Secure``,
``Path=/`` and must not carry ``Domain``.

Issuance stays backwards compatible: the legacy unprefixed name is still
read (and cleared), and plain-HTTP development -- where browsers reject
``__Host-`` cookies because they are not Secure -- keeps the legacy name.
"""

import pytest
from fastapi import Response

from src.api.routes.auth import cookies as cookie_mod

pytestmark = [pytest.mark.security, pytest.mark.unit]

HOST_PREFIXED = "__Host-plexichat_token"
LEGACY = "plexichat_token"


def _secure(monkeypatch, enabled: bool) -> None:
    monkeypatch.setattr(
        cookie_mod,
        "_auth_config",
        lambda: {"security": {"session_cookie_secure": enabled}},
    )


def _set_cookie_headers(response: Response) -> list[str]:
    return [
        value.decode("latin-1")
        for key, value in response.raw_headers
        if key == b"set-cookie"
    ]


def test_wire_name_uses_host_prefix_only_when_secure(monkeypatch):
    _secure(monkeypatch, True)
    assert cookie_mod.session_cookie_name() == HOST_PREFIXED
    _secure(monkeypatch, False)
    assert cookie_mod.session_cookie_name() == LEGACY


def test_secure_issuance_is_host_locked(monkeypatch):
    _secure(monkeypatch, True)
    response = Response()
    cookie_mod.set_session_cookie(response, "tok123")

    header = _set_cookie_headers(response)[0]
    lowered = header.lower()
    assert header.startswith(f"{HOST_PREFIXED}="), header
    assert "secure" in lowered, header
    assert "httponly" in lowered, header
    assert "samesite=lax" in lowered, header
    assert "path=/" in lowered, header
    # __Host- is only accepted without Domain; the issuer must never add one.
    assert "domain=" not in lowered, header


def test_insecure_issuance_falls_back_to_legacy_name(monkeypatch):
    _secure(monkeypatch, False)
    response = Response()
    cookie_mod.set_session_cookie(response, "tok123")

    header = _set_cookie_headers(response)[0]
    assert header.startswith(f"{LEGACY}="), header
    assert "secure" not in header.lower(), header


def test_clear_removes_both_name_variants(monkeypatch):
    _secure(monkeypatch, True)
    response = Response()
    cookie_mod.clear_session_cookie(response)

    headers = _set_cookie_headers(response)
    assert len(headers) == 2, headers
    joined = "\n".join(headers).lower()
    assert f"{LEGACY}=" in joined, joined
    assert f"{HOST_PREFIXED.lower()}=" in joined, joined
    for header in headers:
        lowered = header.lower()
        assert "max-age=0" in lowered, header
        assert "httponly" in lowered, header
        assert "samesite=lax" in lowered, header
        assert "path=/" in lowered, header


def test_read_prefers_host_locked_cookie_over_legacy():
    # The legacy entry is listed first, as an attacker-planted Domain cookie
    # would be; the host-locked credential must still win.
    jar = {LEGACY: "planted-by-subdomain", HOST_PREFIXED: "real-session"}
    assert cookie_mod.get_session_token_from_cookies(jar) == "real-session"


def test_read_falls_back_to_legacy_cookie():
    assert (
        cookie_mod.get_session_token_from_cookies({LEGACY: "old-session"})
        == "old-session"
    )


def test_read_ignores_empty_and_non_string_values():
    assert (
        cookie_mod.get_session_token_from_cookies({HOST_PREFIXED: "", LEGACY: "x"})
        == "x"
    )
    assert cookie_mod.get_session_token_from_cookies({HOST_PREFIXED: 123}) is None
    assert cookie_mod.get_session_token_from_cookies(None) is None
