"""Regression: credential-bearing responses must be uncacheable.

Every ``/auth/*`` response and every response that sets or clears a cookie
carries (or can carry) a session token, a 2FA/passkey challenge, a
password-reset link or account PII. None of them sent ``Cache-Control``, so a
browser or intermediary cache was free to retain and replay them. The
security-headers middleware is the single enforcement point, so the policy is
pinned here rather than in each handler.
"""

from typing import List, Tuple

import pytest

from src.api.middleware import security as security_module
from src.api.middleware.response_policy import enforce_response_policy
from src.api.middleware.security import SecurityHeadersMiddleware

Header = Tuple[bytes, bytes]

_CACHE_CONTROL = b"cache-control"


def _cache_values(headers: List[Header]) -> List[bytes]:
    return [value for name, value in headers if name.lower() == _CACHE_CONTROL]


def _policy(headers=(), path: str = "/api/v1/auth/login") -> List[Header]:
    return enforce_response_policy(list(headers), path=path, api_prefix="/api/v1")


class TestAuthSurface:
    def test_auth_response_without_cache_header_is_no_store(self):
        assert _cache_values(_policy()) == [b"no-store"]

    def test_handler_cannot_make_auth_response_shared_cacheable(self):
        final = _policy([(b"Cache-Control", b"public, max-age=3600")])
        assert _cache_values(final) == [b"no-store"]

    def test_duplicate_cache_headers_collapse_to_one_no_store(self):
        final = _policy(
            [
                (b"Cache-Control", b"private, max-age=60"),
                (b"cache-control", b"no-cache"),
            ]
        )
        assert _cache_values(final) == [b"no-store"]

    def test_every_auth_path_family_is_covered(self):
        for path in (
            "/api/v1/auth",
            "/api/v1/auth/",
            "/api/v1/auth/refresh",
            "/api/v1/auth/2fa/verify",
            "/api/v1/auth/oauth/token",
        ):
            assert _cache_values(_policy(path=path)) == [b"no-store"], path


class TestCookieBearingResponses:
    def test_cookie_setting_response_outside_auth_is_no_store(self):
        final = _policy(
            [(b"Set-Cookie", b"plexichat_token=abc; Path=/; HttpOnly")],
            path="/api/v1/admin/login",
        )
        assert _cache_values(final) == [b"no-store"]

    def test_cookie_clearing_response_is_no_store(self):
        final = _policy(
            [(b"set-cookie", b"plexichat_token=; Max-Age=0; Path=/")],
            path="/api/v1/admin/logout",
        )
        assert _cache_values(final) == [b"no-store"]


_ATTACHMENT = (b"Content-Disposition", b'attachment; filename="transcript.json"')


class TestFileDownloadResponses:
    """A file download carries the private content itself and must not cache."""

    def test_attachment_response_without_cache_header_is_no_store(self):
        final = _policy(
            [_ATTACHMENT],
            path="/api/v1/channels/1/messages/export/export_x/download",
        )
        assert _cache_values(final) == [b"no-store"]

    def test_handler_cannot_make_a_download_shared_cacheable(self):
        final = _policy(
            [_ATTACHMENT, (b"Cache-Control", b"public, max-age=3600")],
            path="/api/v1/artifacts/1/export",
        )
        assert _cache_values(final) == [b"no-store"]

    def test_duplicate_cache_headers_on_a_download_collapse_to_no_store(self):
        final = _policy(
            [
                _ATTACHMENT,
                (b"Cache-Control", b"private, max-age=60"),
                (b"cache-control", b"no-cache"),
            ],
            path="/api/v1/users/@me/data-export/1/download",
        )
        assert _cache_values(final) == [b"no-store"]

    def test_attachment_match_is_case_and_space_insensitive(self):
        final = _policy(
            [(b"content-disposition", b"  Attachment; filename=x.zip")],
            path="/api/v1/users/@me/data-export/1/download",
        )
        assert _cache_values(final) == [b"no-store"]

    def test_inline_disposition_keeps_handler_cache_policy(self):
        """Only downloads are forced; inline media keeps its own policy."""
        final = _policy(
            [
                (b"Content-Disposition", b'inline; filename="a.png"'),
                (b"Cache-Control", b"private, max-age=60"),
            ],
            path="/api/v1/avatars/users/1",
        )
        assert _cache_values(final) == [b"private, max-age=60"]


class TestUnaffectedResponses:
    def test_ordinary_api_response_keeps_handler_cache_policy(self):
        final = _policy(
            [(b"Cache-Control", b"private, max-age=60")], path="/api/v1/users"
        )
        assert _cache_values(final) == [b"private, max-age=60"]

    def test_ordinary_api_response_without_cache_header_is_untouched(self):
        assert _cache_values(_policy(path="/api/v1/users")) == []

    def test_media_response_keeps_its_private_cache_policy(self):
        final = _policy(
            [(b"Cache-Control", b"private, max-age=3600")],
            path="/api/v1/media/attachments/a.png",
        )
        assert _cache_values(final) == [b"private, max-age=3600"]

    def test_lookalike_prefix_is_not_treated_as_auth(self):
        assert _cache_values(_policy(path="/api/v1/authorization/rules")) == []


@pytest.mark.asyncio
async def test_middleware_stamps_no_store_on_auth_response(monkeypatch):
    monkeypatch.setattr(
        security_module,
        "_security_policy",
        lambda: ("/api/v1", (), True),
    )

    async def downstream(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    messages = []

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http",
        "path": "/api/v1/auth/login",
        "method": "POST",
        "headers": [],
        "query_string": b"",
        "client": ("10.0.0.1", 1234),
        "server": ("testserver", 80),
        "scheme": "http",
    }
    await SecurityHeadersMiddleware(downstream)(scope, receive, send)
    start = next(
        message for message in messages if message["type"] == "http.response.start"
    )
    assert _cache_values(list(start["headers"])) == [b"no-store"]


@pytest.mark.asyncio
async def test_middleware_stamps_no_store_on_a_file_download(monkeypatch):
    """A download response is uncacheable even when the handler says nothing."""
    monkeypatch.setattr(
        security_module,
        "_security_policy",
        lambda: ("/api/v1", (), True),
    )

    async def downstream(scope, receive, send):
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-disposition", b'attachment; filename="audit.json"'),
                    (b"cache-control", b"private, max-age=3600"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b"{}"})

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    messages = []

    async def send(message):
        messages.append(message)

    scope = {
        "type": "http",
        "path": "/api/v1/admin/audit/logs/export",
        "method": "GET",
        "headers": [],
        "query_string": b"",
        "client": ("10.0.0.1", 1234),
        "server": ("testserver", 80),
        "scheme": "http",
    }
    await SecurityHeadersMiddleware(downstream)(scope, receive, send)
    start = next(
        message for message in messages if message["type"] == "http.response.start"
    )
    assert _cache_values(list(start["headers"])) == [b"no-store"]
