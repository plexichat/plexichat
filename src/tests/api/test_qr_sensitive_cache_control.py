"""QR images may embed secrets, so their responses must not be shared-cached.

``GET /qr`` renders whatever ``data`` the caller supplies. That is routinely a
TOTP ``otpauth://`` URI, a one-time login link, an invite code, or a WiFi
password. A ``Cache-Control: public, max-age=...`` response lets a forward
proxy / CDN store the rendered image and serve it to another user of the same
shared cache, and turns the secret into at-rest cache content. Fail closed:
these responses must be non-storable by shared caches.

The test calls the real handler and checks the real response it builds, so it
fails against the vulnerable ``public, max-age=86400`` header and passes only
with a genuinely non-cacheable policy.
"""

from __future__ import annotations

import asyncio

from fastapi import Response

from src.api.routes.qr import generate_qr

# Representative sensitive payload: a TOTP enrolment URI carrying the secret.
_SENSITIVE_DATA = (
    "otpauth://totp/Plexichat:alice?secret=JBSWY3DPEHPK3PXP&issuer=Plexichat"
)


def _cache_control(response: Response) -> str:
    return str(response.headers.get("cache-control", "")).lower()


def _is_shared_cacheable(value: str) -> bool:
    """True when a shared cache is permitted to store/reuse the response."""
    directives = {part.strip() for part in value.split(",")}
    if "no-store" in directives or "no-cache" in directives or "private" in directives:
        return False
    return "public" in directives or "max-age" in value or "s-maxage" in value


def test_qr_of_secret_is_not_publicly_cacheable():
    response = asyncio.run(
        generate_qr(data=_SENSITIVE_DATA, size="200x200", format="png")
    )

    # Non-vacuity: the handler really generated a PNG, not an error/empty body.
    assert response.status_code == 200
    assert response.body[:8] == b"\x89PNG\r\n\x1a\n"
    assert response.media_type == "image/png"

    value = _cache_control(response)
    assert not _is_shared_cacheable(value), (
        "a QR embedding caller-supplied secret data must not carry a "
        f"shared-cacheable Cache-Control, got {value!r}"
    )


def test_cache_policy_helper_rejects_the_vulnerable_header():
    """Self-test: the assertion above would have caught the original header."""
    assert _is_shared_cacheable("public, max-age=86400") is True
    assert _is_shared_cacheable("public, max-age=3600") is True
    assert _is_shared_cacheable("no-store") is False
    assert _is_shared_cacheable("private, no-store") is False
    assert _is_shared_cacheable("private, max-age=3600") is False
