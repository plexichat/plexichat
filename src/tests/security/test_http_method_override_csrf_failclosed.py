"""HTTP verb/method tampering must not downgrade the cookie CSRF gate.

The cookie-authenticated CSRF gate in ``AuthenticationMiddleware`` decides
whether a request is state-changing from a *whitelist* of four method names.
Anything outside that whitelist (a non-standard verb, a differently-cased
verb, or a verb that an upstream override header has rewritten to ``GET``)
is silently treated as a safe read and the marker/Origin checks are skipped.

A request that reaches this middleware with an override header is not a read:
the caller is explicitly asking the stack to reinterpret its verb. Treat any
non-safe method, and any method-override header, as mutating so the gate can
never be downgraded to ``GET`` to skip CSRF.

Non-vacuity: every "must reject" case below fails on the pre-fix whitelist
(the middleware records no auth_error and still verifies the cookie token).
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _run(headers, method="POST", path="/api/v1/foo"):
    """Drive the real AuthenticationMiddleware with a cookie-bearing request."""
    from src.api.middleware.authentication import AuthenticationMiddleware

    scope_headers = [
        (b"host", b"testserver"),
        (b"cookie", b"plexichat_token=abc123"),
    ]
    scope_headers.extend(headers)
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": scope_headers,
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


def _csrf_rejected(auth_error, verify_called):
    return auth_error == "CSRF validation failed" and not verify_called


@pytest.mark.parametrize(
    "method",
    ["PROPFIND", "MKCOL", "post", "PATCH"],
    ids=["propfind", "mkcol", "lowercase-post", "patch-control"],
)
def test_unrecognized_or_nonstandard_verb_requires_csrf(method):
    """Only real reads (GET/HEAD) may skip the marker; everything else fails closed."""
    result = _run([(b"origin", b"https://evil.example")], method=method)
    assert _csrf_rejected(*result), (method, result)


@pytest.mark.parametrize(
    "override_key",
    [b"x-http-method-override", b"x-method-override"],
    ids=["x-http-method-override", "x-method-override"],
)
def test_method_override_cannot_downgrade_a_write_to_get(override_key):
    """An override header that rewrites a write to GET must still face CSRF.

    The scope's method is what the stack routes on, so a proxy/middleware that
    honours the override hands us a ``GET`` scope for a write the browser sent
    as POST. The override header itself proves this is not a safe read.
    """
    result = _run(
        [(override_key, b"POST"), (b"origin", b"https://evil.example")],
        method="GET",
    )
    assert _csrf_rejected(*result), (override_key, result)


def test_plain_get_read_still_allowed():
    """Positive control: a genuine read is unaffected."""
    auth_error, verified = _run([(b"origin", b"https://evil.example")], method="GET")
    assert auth_error is None and verified, (auth_error, verified)


def test_marked_post_still_allowed():
    """Positive control: the real client's marked POST is unaffected."""
    auth_error, verified = _run(
        [
            (b"x-plexichat-request", b"1"),
            (b"sec-fetch-site", b"same-origin"),
        ],
        method="POST",
    )
    assert auth_error is None and verified, (auth_error, verified)
