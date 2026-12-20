"""Avatar/icon image responses must not be shared-cached or CORS-wildcard.

``GET /api/v1/avatars/users/{id}`` and ``GET /api/v1/avatars/servers/{id}``
serve raw user-uploaded image bytes. Avatar/icon uploads are an unauthenticated
write surface for recovery codes, invite codes, one-time links and other
credential material embedded in an image. Serving those bytes with
``Cache-Control: public, max-age=86400`` plus a hardcoded
``Access-Control-Allow-Origin: *`` lets a shared proxy/CDN store and re-serve
the secret to another user of that cache, and lets any web origin read the
bytes cross-origin.

This is the same defect class as the N1433 QR fix (N1433 covers only ``/qr``).
The test drives the real handlers with a secret-bearing body and fails on the
vulnerable headers, so it is a genuine regression guard rather than a vacuous
header check.
"""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path
from types import SimpleNamespace

from starlette.requests import Request

from src.api.routes.avatars import routes as av_routes

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/api/routes/avatars/routes.py"

# A sentinel credential embedded in the served image body, plus a valid PNG
# magic prefix so the response is a real image, not an error/empty body.
_SECRET = b"RECOVERY-CODE-7F3A-9C21-BE42"
_PNG_BODY = b"\x89PNG\r\n\x1a\n" + _SECRET


def _request(path: str) -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": path,
            "headers": [],
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


def _is_shared_cacheable(value: str) -> bool:
    """True when a shared cache is permitted to store/reuse the response."""
    directives = {part.strip() for part in value.split(",")}
    if "no-store" in directives or "no-cache" in directives or "private" in directives:
        return False
    return "public" in directives or "max-age" in value or "s-maxage" in value


def _fake_avatars() -> SimpleNamespace:
    def _data(*_args, **_kwargs):
        return (_PNG_BODY, "image/png", "checksum-secret")

    return SimpleNamespace(
        get_user_avatar_data=_data,
        get_user_avatar_checksum=lambda _uid: None,
        get_server_icon_data=_data,
        get_server_icon_checksum=lambda _sid: None,
    )


def _assert_secret_body_is_not_public(monkeypatch, handler, path, cache) -> None:
    monkeypatch.setattr(av_routes.api, "get_avatars", _fake_avatars)
    monkeypatch.setattr(av_routes, "is_serve_safe", lambda *_a, **_k: True)
    cache.clear()
    # The resolved-payload caches short-circuit the manager lookup: a warm
    # entry from another test for the same id would serve different bytes.
    av_routes._user_payload_cache.clear()
    av_routes._icon_payload_cache.clear()

    response = asyncio.run(handler(1, _request(path)))

    # Non-vacuity: the handler really served the secret-bearing PNG body.
    assert response.status_code == 200
    assert response.body == _PNG_BODY
    assert _SECRET in response.body
    assert response.media_type == "image/png"

    cache_control = str(response.headers.get("cache-control", "")).lower()
    assert not _is_shared_cacheable(cache_control), (
        "a secret-bearing avatar/icon response must not carry a "
        f"shared-cacheable Cache-Control, got {cache_control!r}"
    )
    assert response.headers.get("access-control-allow-origin") != "*", (
        "a secret-bearing avatar/icon response must not grant wildcard CORS"
    )


def test_user_avatar_secret_body_is_not_publicly_cacheable(monkeypatch):
    _assert_secret_body_is_not_public(
        monkeypatch,
        av_routes.get_user_avatar,
        "/api/v1/avatars/users/1",
        av_routes._avatar_checksum_cache,
    )


def test_server_icon_secret_body_is_not_publicly_cacheable(monkeypatch):
    _assert_secret_body_is_not_public(
        monkeypatch,
        av_routes.get_server_icon,
        "/api/v1/avatars/servers/1",
        av_routes._icon_checksum_cache,
    )


def test_cache_policy_helper_rejects_the_vulnerable_headers():
    """Self-test: the assertions above would have caught the original headers."""
    assert _is_shared_cacheable("public, max-age=86400") is True
    assert _is_shared_cacheable("public, max-age=3600") is True
    assert _is_shared_cacheable("no-store") is False
    assert _is_shared_cacheable("private, max-age=3600") is False


def _committed_blob() -> str:
    """Read the source from HEAD, not the working tree (stale-copy guard)."""
    proc = subprocess.run(
        ["git", "show", f"HEAD:{_TARGET}"],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def test_committed_avatar_source_has_no_public_cache_or_wildcard_cors():
    """Pin the fix in the committed tree so a stale stage cannot revert it."""
    blob = _committed_blob()
    assert "public, max-age" not in blob, (
        "committed avatar/icon responses must not be publicly cacheable"
    )
    assert "Access-Control-Allow-Origin" not in blob, (
        "committed avatar/icon responses must not hardcode a CORS origin "
        "(the response-policy middleware applies the configured allowlist)"
    )
    assert blob.count('"Cache-Control": "no-store"') >= 4, (
        "all four avatar/icon serve branches must fail closed with no-store"
    )
