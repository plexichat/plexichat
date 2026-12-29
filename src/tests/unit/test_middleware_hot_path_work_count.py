"""The body/CORS layers must not pay ``BaseHTTPMiddleware`` on every request.

``JSONDepthGuardMiddleware``, ``MaxBodySizeMiddleware`` and the inline
``CORSPreflightMiddleware`` only ever act on request bodies or OPTIONS
preflights, yet each used to be a ``BaseHTTPMiddleware``: every plain GET paid
a task group, two memory-object streams and a request/response copy per layer
(~250 us of CPU each in a tight ASGI loop). They are pure ASGI now, so an
ordinary authenticated GET enters none of them.

The header test freezes the exact on-the-wire headers of a sample of routes so
the rewrite is provably byte-identical for clients.
"""

from unittest.mock import patch

# Captured from the BaseHTTPMiddleware implementation at the pre-fix HEAD and
# deliberately exact (order included): the rewrite may change how the layers
# are built, never what a client receives.
_SAMPLE_HEADERS = {
    "/api/v1/users/@me": [
        ("content-length", "305"),
        ("content-type", "application/json"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("x-permitted-cross-domain-policies", "none"),
        ("x-xss-protection", "1; mode=block"),
        ("x-frame-options", "SAMEORIGIN"),
        (
            "content-security-policy",
            "default-src 'none'; object-src 'none'; frame-ancestors 'none'; "
            "base-uri 'none'",
        ),
        ("strict-transport-security", "max-age=31536000; includeSubDomains"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        ),
    ],
    "/api/v1/version": [
        ("content-length", "227"),
        ("content-type", "application/json"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("x-permitted-cross-domain-policies", "none"),
        ("x-xss-protection", "1; mode=block"),
        ("x-frame-options", "SAMEORIGIN"),
        (
            "content-security-policy",
            "default-src 'none'; object-src 'none'; frame-ancestors 'none'; "
            "base-uri 'none'",
        ),
        ("strict-transport-security", "max-age=31536000; includeSubDomains"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        ),
    ],
    "/api/v1/health": [
        ("content-length", "332"),
        ("content-type", "application/json"),
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        ("x-permitted-cross-domain-policies", "none"),
        ("x-xss-protection", "1; mode=block"),
        ("x-frame-options", "SAMEORIGIN"),
        (
            "content-security-policy",
            "default-src 'none'; object-src 'none'; frame-ancestors 'none'; "
            "base-uri 'none'",
        ),
        ("strict-transport-security", "max-age=31536000; includeSubDomains"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        ),
    ],
}


def test_authenticated_get_enters_no_base_http_middleware(test_client, auth_headers):
    from starlette.middleware.base import BaseHTTPMiddleware

    entered = []
    original = BaseHTTPMiddleware.__call__

    async def counted(self, scope, receive, send):
        entered.append(type(self).__name__)
        return await original(self, scope, receive, send)

    with patch.object(BaseHTTPMiddleware, "__call__", counted):
        response = test_client.get("/api/v1/users/@me", headers=auth_headers)

    assert response.status_code == 200, response.text[:300]
    assert entered == [], (
        "a GET request re-entered BaseHTTPMiddleware layers that have nothing "
        f"to do for it: {entered}"
    )


def test_sample_route_headers_are_byte_identical(test_client, auth_headers):
    for path, expected in _SAMPLE_HEADERS.items():
        headers = auth_headers if path == "/api/v1/users/@me" else {}
        response = test_client.get(path, headers=headers)
        assert response.status_code == 200, (path, response.text[:300])
        # Content-Length follows the generated body (random ids/usernames), so
        # pin its value against the actual bytes and the header order/presence
        # against the snapshot without hard-coding a host-dependent length.
        actual = response.headers.multi_items()
        assert [h for h in actual if h[0] != "content-length"] == [
            h for h in expected if h[0] != "content-length"
        ], path
        assert response.headers["content-length"] == str(len(response.content)), path
