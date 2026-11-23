"""Fetch-metadata headers may DENY but never GRANT CSRF trust.

``Sec-Fetch-Site`` is an ordinary client-supplied HTTP header at the server
boundary. A caller that can set headers (header-injecting proxy/extension,
permissive forwarder) can forge ``Sec-Fetch-Site: same-origin`` and, on the
old policy, skip the ``X-Plexichat-Request`` marker and Origin/Referer
allowlist on a cookie-authenticated mutation. Duplicating the header with a
``same-origin`` first value smuggles the same bypass past the ``cross-site``
deny (``Headers.get`` returns the first value only).

Regression: the marker is ALWAYS required for cookie-authenticated mutations
and duplicated fetch metadata fails closed. Fetch metadata is used only in
the safe direction — ``cross-site`` is a hard deny.

Non-vacuity: each "must reject" case fails on the pre-fix gate and passes
only with the fail-closed policy.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _run(extra_headers, method="POST", path="/api/v1/foo"):
    """Drive the real AuthenticationMiddleware with a cookie-bearing mutation."""
    from src.api.middleware.authentication import AuthenticationMiddleware

    headers = [(b"host", b"testserver"), (b"cookie", b"plexichat_token=abc123")]
    for name, value in extra_headers:
        headers.append((name, value))
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": headers,
        "query_string": b"",
        "client": ("testclient", 50000),
        "scheme": "http",
        "server": ("testserver", 80),
    }

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        pass

    async def inner(scope, receive_, send_):
        await send_({"type": "http.response.start", "status": 200, "headers": []})

    fake_auth = MagicMock()
    fake_auth.verify_token.return_value = SimpleNamespace(user_id=7)
    fake_auth.is_api_access_token_required.return_value = False
    with (
        patch("src.api.is_self_test_request", return_value=False),
        patch("src.api.get_auth", return_value=fake_auth),
        patch("src.api.get_db", return_value=None),
    ):
        asyncio.run(AuthenticationMiddleware(inner)(scope, receive, send))
    return scope["state"].get("auth_error"), fake_auth.verify_token.called


def _rejected(auth_error, verify_called):
    return auth_error == "CSRF validation failed" and not verify_called


def test_forged_same_origin_without_marker_is_rejected():
    """A spoofed 'same-origin' header cannot skip the marker requirement."""
    auth_error, verified = _run(
        [
            (b"sec-fetch-site", b"same-origin"),
            (b"origin", b"https://evil.example"),
        ]
    )
    assert _rejected(auth_error, verified), (auth_error, verified)


def test_forged_same_origin_without_marker_or_origin_is_rejected():
    """Even with no Origin to cross-check, the marker is still mandatory."""
    auth_error, verified = _run([(b"sec-fetch-site", b"same-origin")])
    assert _rejected(auth_error, verified), (auth_error, verified)


def test_duplicate_sec_fetch_site_fails_closed():
    """A 'same-origin' first value cannot smuggle past a 'cross-site' second."""
    auth_error, verified = _run(
        [
            (b"sec-fetch-site", b"same-origin"),
            (b"sec-fetch-site", b"cross-site"),
            (b"x-plexichat-request", b"1"),
            (b"origin", b"http://testserver"),
        ]
    )
    assert _rejected(auth_error, verified), (auth_error, verified)


def test_cross_site_still_hard_denied_with_marker_and_allowlisted_origin():
    """Pin the safe direction: cross-site is denied regardless of other headers."""
    auth_error, verified = _run(
        [
            (b"sec-fetch-site", b"cross-site"),
            (b"x-plexichat-request", b"1"),
            (b"origin", b"http://testserver"),
        ]
    )
    assert _rejected(auth_error, verified), (auth_error, verified)


def test_same_site_without_marker_is_rejected():
    """same-site is not a CSRF boundary; it still requires the marker."""
    auth_error, verified = _run([(b"sec-fetch-site", b"same-site")])
    assert _rejected(auth_error, verified), (auth_error, verified)


def test_same_origin_with_marker_is_accepted():
    """Positive control: the real client (which always sends the marker) works."""
    auth_error, verified = _run(
        [
            (b"sec-fetch-site", b"same-origin"),
            (b"x-plexichat-request", b"1"),
        ]
    )
    assert auth_error is None and verified, (auth_error, verified)


def test_non_browser_marker_flow_is_preserved():
    """Positive control: no fetch metadata + marker + no Origin is unchanged."""
    auth_error, verified = _run([(b"x-plexichat-request", b"1")])
    assert auth_error is None and verified, (auth_error, verified)


def test_refresh_helper_rejects_duplicate_sec_fetch_site():
    """The route-level refresh CSRF helper mirrors the fail-closed policy."""
    from src.api.routes.auth.sessions import _cookie_csrf_allowed

    req = type(
        "_Req",
        (),
        {
            "headers": type(
                "_H",
                (),
                {
                    "getlist": lambda self, key: ["same-origin", "cross-site"],
                    "get": lambda self, key, default=None: (
                        "1" if key == "X-Plexichat-Request" else default
                    ),
                },
            )()
        },
    )()
    assert _cookie_csrf_allowed(req) is False
