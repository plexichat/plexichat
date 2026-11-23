"""Immutable static caching must be keyed to a content-hash-looking filename.

The static router used to grant ``public, max-age=31536000, immutable`` to ANY
.js/.css/font file (by extension) and to ANY path under /assets/ (by prefix),
without requiring the filename to carry a content hash. A non-hashed asset is
served from a stable URL, so once a browser or shared cache stores it as
immutable it will never revalidate for a year: an in-place content change or an
upgrade that reuses the URL keeps serving stale content forever. That is the
"stale cache serving attacker-influenced content" failure mode -- a cached
vulnerable/malicious payload cannot be evicted by simply fixing the file.

The fix fails closed: immutable caching is emitted only when the filename
carries a hash-like segment (e.g. ``index-a1b2c3d4.js``); otherwise the short,
revalidatable policy is used. HTML is never immutable, and SVG/JS content is
still served with the correct Content-Type plus nosniff.
"""

from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from src.static_client.router import StaticClientMiddleware, _ResolvedFile


def _middleware() -> StaticClientMiddleware:
    mw = object.__new__(StaticClientMiddleware)
    mw._cfg = SimpleNamespace(
        cache_control=SimpleNamespace(
            html="no-store, max-age=0",
            hashed_assets="public, max-age=31536000, immutable",
            other="public, max-age=300",
        ),
        security_headers=SimpleNamespace(
            x_content_type_options="nosniff",
            x_frame_options="SAMEORIGIN",
            referrer_policy="strict-origin-when-cross-origin",
            permissions_policy="geolocation=()",
            content_security_policy="default-src 'self'",
        ),
    )
    return mw


def _classify(root: Path, rel: str) -> _ResolvedFile:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"x")
    return _middleware()._classify(target)


def test_plain_js_without_hash_is_not_immutable(tmp_path: Path) -> None:
    resolved = _classify(tmp_path, "app.js")
    assert "immutable" not in resolved.cache_control.lower(), (
        "a non-hashed .js served from a stable URL must not be cached forever"
    )


def test_plain_css_without_hash_is_not_immutable(tmp_path: Path) -> None:
    resolved = _classify(tmp_path, "dashboard.css")
    assert "immutable" not in resolved.cache_control.lower()


def test_svg_under_assets_without_hash_is_not_immutable(tmp_path: Path) -> None:
    # Prefix matching used to hand every /assets/* file a year-long immutable
    # cache, including script-bearing SVG with no hash in its name.
    resolved = _classify(tmp_path, "assets/logo.svg")
    assert "immutable" not in resolved.cache_control.lower()


def test_hashed_js_keeps_immutable_cache(tmp_path: Path) -> None:
    resolved = _classify(tmp_path, "index-a1b2c3d4.js")
    assert "immutable" in resolved.cache_control.lower()


def test_hashed_css_keeps_immutable_cache(tmp_path: Path) -> None:
    resolved = _classify(tmp_path, "app.abc12345.css")
    assert "immutable" in resolved.cache_control.lower()


def test_html_is_never_immutable_even_with_hash_like_name(tmp_path: Path) -> None:
    resolved = _classify(tmp_path, "index-a1b2c3d4.html")
    assert resolved.is_html is True
    assert "immutable" not in resolved.cache_control.lower()
    assert "no-store" in resolved.cache_control.lower()


def test_svg_response_has_correct_type_and_nosniff(tmp_path: Path) -> None:
    """Pin the content-type/nosniff behaviour: no confusion for active types."""
    target = tmp_path / "assets" / "logo-a1b2c3d4.svg"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"<svg xmlns='http://www.w3.org/2000/svg'></svg>")
    mw = _middleware()
    resolved = mw._classify(target)
    messages = []

    async def send(message):
        messages.append(message)

    asyncio.run(mw._send_file(send, resolved, head_only=True, scope={"headers": []}))

    headers = {k.lower(): v for k, v in messages[0]["headers"]}
    assert headers[b"content-type"] == b"image/svg+xml"
    assert headers[b"x-content-type-options"] == b"nosniff"
