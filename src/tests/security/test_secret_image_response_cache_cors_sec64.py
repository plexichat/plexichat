"""Avatar/icon responses can carry secrets: never cache them or grant wildcard CORS.

GET /api/v1/avatars/users/{id} and GET /api/v1/avatars/servers/{id} serve raw
user-supplied image bytes. Those bytes routinely encode recovery codes, invite
codes, one-time login links and similar credential material. The handlers used
to emit ``Cache-Control: public, max-age=...`` plus a hardcoded
``Access-Control-Allow-Origin: *``: a shared proxy/CDN could retain and
re-serve the secret, and any web origin could read it. This is the same defect
class already fixed for /qr and signed media, but these two endpoints were
missed. CORS belongs to the configured middleware allowlist, never to a handler.

The tests drive the real handlers with a secret-bearing body, so they fail
against the original headers and pass only with no-store + no handler CORS.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

import pytest
from starlette.requests import Request

from src.api.routes.avatars import routes as av_routes

_SECRET = b"RECOVERY-CODE-7F3A-9C21-BE42-SEC64"
_PNG = b"\x89PNG\r\n\x1a\n" + _SECRET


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


def _shared_cacheable(value: str) -> bool:
    """True when a shared cache is allowed to store and re-serve the body."""
    directives = {part.strip() for part in value.split(",")}
    if {"no-store", "no-cache", "private"} & directives:
        return False
    return "public" in directives or "max-age" in value or "s-maxage" in value


@pytest.fixture(autouse=True)
def _cold_caches():
    caches = (
        av_routes._avatar_checksum_cache,
        av_routes._avatar_absent_cache,
        av_routes._icon_checksum_cache,
        av_routes._icon_absent_cache,
        av_routes._user_payload_cache,
        av_routes._icon_payload_cache,
        av_routes._user_initials_cache,
        av_routes._server_initials_cache,
    )
    for cache in caches:
        cache.clear()
    yield
    for cache in caches:
        cache.clear()


def _render(monkeypatch, handler, path: str):
    def _data(*_args, **_kwargs):
        return (_PNG, "image/png", "checksum-secret")

    fake = SimpleNamespace(
        get_user_avatar_data=_data,
        get_user_avatar_checksum=lambda _uid: None,
        get_server_icon_data=_data,
        get_server_icon_checksum=lambda _sid: None,
    )
    monkeypatch.setattr(av_routes.api, "get_avatars", lambda: fake)
    monkeypatch.setattr(av_routes, "is_serve_safe", lambda *_a, **_k: True)

    response = asyncio.run(handler(1, _request(path)))
    # Non-vacuity: the handler really served the secret-bearing image bytes.
    assert response.status_code == 200
    assert response.body == _PNG
    assert _SECRET in response.body
    assert response.media_type == "image/png"
    return response


@pytest.mark.parametrize(
    "handler,path",
    [
        (av_routes.get_user_avatar, "/api/v1/avatars/users/1"),
        (av_routes.get_server_icon, "/api/v1/avatars/servers/1"),
    ],
)
def test_secret_image_response_is_never_shared_cacheable(monkeypatch, handler, path):
    response = _render(monkeypatch, handler, path)
    value = str(response.headers.get("cache-control", "")).lower()
    assert not _shared_cacheable(value), (
        "user-supplied image bytes may embed credentials; "
        "the response must not be shared-cacheable, got %r" % value
    )
    assert "no-store" in value, "expected no-store, got %r" % value


@pytest.mark.parametrize(
    "handler,path",
    [
        (av_routes.get_user_avatar, "/api/v1/avatars/users/1"),
        (av_routes.get_server_icon, "/api/v1/avatars/servers/1"),
    ],
)
def test_handler_does_not_hand_out_cors(monkeypatch, handler, path):
    """CORS must come from the configured middleware allowlist, not the handler."""
    response = _render(monkeypatch, handler, path)
    assert response.headers.get("access-control-allow-origin") != "*"
    assert response.headers.get("access-control-allow-methods") is None


def test_all_four_serve_branches_fail_closed_in_source():
    """Static guard covering the uploaded and generated-default branches."""
    source = (
        Path(__file__).resolve().parents[3] / "src/api/routes/avatars/routes.py"
    ).read_text(encoding="utf-8")
    assert "public, max-age" not in source, "no serve branch may be publicly cacheable"
    assert "Access-Control-Allow-Origin" not in source, (
        "handlers must not build CORS grants; the middleware owns them"
    )
    assert source.count('"Cache-Control": "no-store"') >= 4, (
        "all four avatar/icon serve branches must emit no-store"
    )


def test_cache_policy_helper_rejects_the_vulnerable_headers():
    """Self-test: the assertions above catch the original header pair."""
    assert _shared_cacheable("public, max-age=86400") is True
    assert _shared_cacheable("public, max-age=3600") is True
    assert _shared_cacheable("s-maxage=600") is True
    assert _shared_cacheable("no-store") is False
    assert _shared_cacheable("private, no-store") is False
