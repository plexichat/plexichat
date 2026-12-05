"""Secret-bearing QR responses must not be shared-cached or cross-origin readable.

GET /qr renders caller-supplied data. That is routinely a TOTP ``otpauth://``
URI, a one-time login link, an invite code or a WiFi password. A public,
max-age response lets a shared proxy/CDN store the rendered secret and serve
it to another user of that cache, and a hardcoded wildcard CORS grant lets
any web origin read it. Both are session-hijack capable. The test drives the
real handler, so it fails against the original public/max-age + wildcard
headers and passes only with a genuinely non-cacheable, non-cross-origin
response.
"""

from __future__ import annotations

import asyncio

from fastapi import Response

from src.api.routes.qr import generate_qr

_SENSITIVE_DATA = (
    "otpauth://totp/Plexichat:alice?secret=JBSWY3DPEHPK3PXP&issuer=Plexichat"
)


def _cache_control(response: Response) -> str:
    return str(response.headers.get("cache-control", "")).lower()


def _is_shared_cacheable(value: str) -> bool:
    """True when a shared cache is permitted to store/reuse the response."""
    directives = {part.strip() for part in value.split(",")}
    if {"no-store", "no-cache", "private"} & directives:
        return False
    return "public" in directives or "max-age" in value or "s-maxage" in value


def _render() -> Response:
    response = asyncio.run(
        generate_qr(data=_SENSITIVE_DATA, size="200x200", format="png")
    )
    # Non-vacuity: the handler really produced a PNG, not an error/empty body.
    assert response.status_code == 200
    assert response.body[:8] == b"\x89PNG\r\n\x1a\n"
    assert response.media_type == "image/png"
    return response


def test_qr_of_secret_is_not_publicly_cacheable():
    value = _cache_control(_render())
    assert not _is_shared_cacheable(value), (
        "a QR embedding caller-supplied secret data must not be shared-cacheable, "
        f"got {value!r}"
    )
    assert "no-store" in value, f"expected no-store, got {value!r}"


def test_qr_of_secret_has_no_hardcoded_wildcard_cors():
    response = _render()
    origin = response.headers.get("access-control-allow-origin")
    assert origin != "*", "wildcard CORS lets any origin read a secret-bearing QR"


def test_cache_policy_helper_rejects_the_vulnerable_header():
    """Self-test: the assertion above would have caught the original header."""
    assert _is_shared_cacheable("public, max-age=86400") is True
    assert _is_shared_cacheable("public, max-age=3600") is True
    assert _is_shared_cacheable("s-maxage=600") is True
    assert _is_shared_cacheable("no-store") is False
    assert _is_shared_cacheable("private, no-store") is False
    assert _is_shared_cacheable("private, max-age=3600") is False
