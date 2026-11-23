"""A QR that encodes caller-supplied secrets must not grant wildcard CORS.

``GET /qr`` renders whatever ``data`` the caller supplies -- routinely a TOTP
``otpauth://`` URI, a one-time login link, an invite code or a WiFi password.
The N1433 fix replaced the ``public, max-age=86400`` cache policy with
``no-store`` but left the hardcoded ``Access-Control-Allow-Origin: *`` in
place. That is the other half of the same defect class fixed for avatar/icon
responses (N1510): any web origin can fetch the rendered image and read the
secret out of it. Drop the hardcoded grant so the response-policy middleware
applies the configured CORS allowlist instead.

The test drives the real handler with a secret-bearing payload and asserts on
the real response it builds, so it fails against the current wildcard header.
"""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path

from src.api.routes.qr import generate_qr

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/api/routes/qr.py"

# A TOTP enrolment URI: high-entropy credential material in the encoded image.
_SECRET = "otpauth://totp/Plexichat:alice?secret=JBSWY3DPEHPK3PXP&issuer=Plexichat"
_OTHER = "otpauth://totp/Plexichat:alice?secret=AAAAAAAAAAAAAAAA&issuer=Plexichat"


def _render(data: str):
    return asyncio.run(generate_qr(data=data, size="200x200", format="png"))


def test_qr_of_secret_has_no_wildcard_cors():
    response = _render(_SECRET)

    # Non-vacuity: the handler really rendered a PNG from the secret input.
    assert response.status_code == 200
    assert response.body[:8] == b"\x89PNG\r\n\x1a\n"
    assert response.media_type == "image/png"
    assert response.body != _render(_OTHER).body, (
        "the served image must actually depend on the secret-bearing input"
    )

    # Cache half of the defect class (N1433) stays fixed.
    cache_control = str(response.headers.get("cache-control", "")).lower()
    assert "no-store" in cache_control or "private" in cache_control, (
        f"a secret-bearing QR must stay non-shared-cacheable, got {cache_control!r}"
    )

    # The remaining gap: a hardcoded wildcard CORS grant lets any origin read
    # the secret-bearing image. Fail closed -- no hardcoded ACAO header.
    assert response.headers.get("access-control-allow-origin") != "*", (
        "a secret-bearing QR response must not grant wildcard CORS; "
        "let the configured allowlist decide"
    )


def _committed_blob() -> str:
    """Read the source from HEAD, not the working tree (stale-stage guard)."""
    proc = subprocess.run(
        ["git", "show", f"HEAD:{_TARGET}"],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def test_committed_qr_source_has_no_wildcard_cors():
    """Pin the fix in the committed tree so a stale stage cannot revert it."""
    blob = _committed_blob()
    assert "Access-Control-Allow-Origin" not in blob, (
        "committed QR responses must not hardcode a CORS origin "
        "(the response-policy middleware applies the configured allowlist)"
    )
    assert '"Cache-Control": "no-store"' in blob, (
        "the committed QR response must keep the no-store cache policy"
    )
