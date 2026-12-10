"""Regression tests for CSRF handling of Sec-Fetch-Site fetch metadata.

Fetch metadata may only DENY (``cross-site``), never GRANT trust: it is a
client-supplied header, so even ``same-origin`` can be forged and must not
waive the ``X-Plexichat-Request`` marker. ``same-site`` admits any sibling
subdomain, and ``none`` is emitted for initiator-less/non-fetch contexts. All
of these must keep requiring both the marker and the Origin/Referer allowlist.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest


@pytest.fixture(autouse=True)
def _fresh_cors_allowlist():
    """Re-read the CORS allowlist for every test.

    ``get_cors_origins`` serves a cached snapshot: a module that patches the
    config and warms it leaves this test judging ``Origin`` against another
    test's allowlist when both share an xdist worker.
    """
    from src.api.middleware.policy_cache import clear_cors_origins_cache

    clear_cors_origins_cache()
    yield
    clear_cors_origins_cache()


def _run(extra_headers, method="POST", path="/api/v1/foo"):
    from src.api.middleware.authentication import AuthenticationMiddleware

    headers = [
        (b"host", b"testserver"),
        (b"cookie", b"plexichat_token=abc123"),
    ]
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

    messages = []

    async def send(message):
        messages.append(message)

    async def inner(scope, receive_, send_):
        await send_({"type": "http.response.start", "status": 200, "headers": []})
        await send_({"type": "http.response.body", "body": b"ok"})

    fake_auth = MagicMock()
    fake_auth.verify_token.return_value = SimpleNamespace(user_id=7)
    fake_auth.is_api_access_token_required.return_value = False

    with (
        patch("src.api.is_self_test_request", return_value=False),
        patch("src.api.get_auth", return_value=fake_auth),
        patch("src.api.get_db", return_value=None),
    ):
        asyncio.run(AuthenticationMiddleware(inner)(scope, receive, send))
    return scope, fake_auth


class TestFetchMetadataCsrf:
    def test_same_site_without_marker_rejected(self):
        scope, fake_auth = _run([(b"sec-fetch-site", b"same-site")])
        assert scope["state"]["auth_error"] == "CSRF validation failed"
        fake_auth.verify_token.assert_not_called()

    def test_same_site_with_marker_but_unlisted_origin_rejected(self):
        scope, fake_auth = _run(
            [
                (b"sec-fetch-site", b"same-site"),
                (b"x-plexichat-request", b"1"),
                (b"origin", b"https://evil.example"),
            ]
        )
        assert scope["state"]["auth_error"] == "CSRF validation failed"
        fake_auth.verify_token.assert_not_called()

    def test_same_site_with_marker_and_allowed_origin_accepted(self):
        scope, fake_auth = _run(
            [
                (b"sec-fetch-site", b"same-site"),
                (b"x-plexichat-request", b"1"),
                (b"origin", b"http://testserver"),
            ]
        )
        assert "auth_error" not in scope["state"]
        fake_auth.verify_token.assert_called_once()
        assert scope["state"]["cookie_auth"] is True

    def test_none_without_marker_rejected(self):
        scope, fake_auth = _run([(b"sec-fetch-site", b"none")])
        assert scope["state"]["auth_error"] == "CSRF validation failed"
        fake_auth.verify_token.assert_not_called()

    def test_none_with_marker_and_allowed_referer_accepted(self):
        scope, fake_auth = _run(
            [
                (b"sec-fetch-site", b"none"),
                (b"x-plexichat-request", b"1"),
                (b"referer", b"http://testserver/settings"),
            ]
        )
        assert "auth_error" not in scope["state"]
        fake_auth.verify_token.assert_called_once()
        assert scope["state"]["cookie_auth"] is True

    def test_unknown_fetch_site_value_requires_marker(self):
        scope, fake_auth = _run([(b"sec-fetch-site", b"some-future-value")])
        assert scope["state"]["auth_error"] == "CSRF validation failed"
        fake_auth.verify_token.assert_not_called()

    def test_same_origin_header_alone_cannot_skip_marker(self):
        # Fetch metadata is a client-supplied header: it may only DENY
        # (cross-site), never GRANT trust. A forged "same-origin" value must
        # still carry the marker, so the marker requirement is not overridable.
        scope, fake_auth = _run([(b"sec-fetch-site", b"same-origin")])
        assert scope["state"]["auth_error"] == "CSRF validation failed"
        fake_auth.verify_token.assert_not_called()
