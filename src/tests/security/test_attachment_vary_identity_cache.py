"""Authenticated attachment responses must vary on the caller's identity.

``GET /api/v1/media/attachments/{filename}`` serves bytes that are gated by the
caller's ``Authorization`` bearer token *or* the ``plexichat_token`` cookie and
by a per-file access check (``check_file_access``). The route stamps
``Cache-Control: private, max-age=3600`` with ``Vary: Origin, Range`` -- it
never varies on ``Authorization`` or ``Cookie``. A shared proxy/CDN keyed only
by the URL path (or one configured to cache despite ``private``) can therefore
replay one user's private attachment to a different user of the same cache.

Fail closed: a credential-gated, max-age attachment response MUST vary on both
identity-bearing request headers. The test drives the real registered handler
with a secret-bearing body behind a real token gate, so it fails against the
current ``Vary: Origin, Range`` and only passes once identity is part of the
cache key.
"""

from __future__ import annotations

import asyncio
import subprocess
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

from fastapi import FastAPI
from starlette.requests import Request

import src.api as api_module
from src.api import media_serving
from src.api.middleware import authentication as auth_middleware

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/api/media_serving.py"

_FILENAME = "private-transcript.png"
_TOKEN = "user-secret-token"
_SECRET = b"USER-SPECIFIC-ATTACHMENT-SECRET-7F3A-9C21-BE42"
_USER_ID = 42


def _request() -> Request:
    path = f"/api/v1/media/attachments/{_FILENAME}"
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": path,
            "raw_path": path.encode(),
            "headers": [
                (b"authorization", f"Bearer {_TOKEN}".encode()),
                (b"host", b"testserver"),
            ],
            "query_string": b"",
            "client": ("127.0.0.1", 12345),
            "scheme": "http",
            "server": ("testserver", 80),
            "state": {},
        }
    )


def _fake_media():
    def _stream(storage_path, content_type, backend):
        return BytesIO(_SECRET), len(_SECRET), "image/png"

    return SimpleNamespace(
        verify_signed_url=lambda *_a, **_k: (False, None),
        check_file_access=lambda filename, user_id: (
            filename == _FILENAME and int(user_id) == _USER_ID
        ),
        get_file_stream_optimized=_stream,
    )


def _fake_db():
    row = {
        "id": 1,
        "storage_backend": "local",
        "storage_path": f"objects/{_FILENAME}",
        "content_type": "image/png",
        "original_filename": _FILENAME,
        "scan_status": "clean",
    }

    def _fetch_one(query, params=()):
        if "deleted = 0" in query:
            return row
        return {"scan_status": "clean", "deleted": 0}

    return SimpleNamespace(fetch_one=_fetch_one)


async def _collect(body_iterator) -> bytes:
    return b"".join([chunk async for chunk in body_iterator])


def _serve_secret(monkeypatch):
    """Drive the real attachment handler and return its response + body."""
    monkeypatch.setattr(api_module, "get_media", _fake_media)
    monkeypatch.setattr(api_module, "get_db", _fake_db)
    monkeypatch.setattr(api_module, "get_admin", lambda: None)
    monkeypatch.setattr(
        api_module,
        "get_auth",
        lambda: SimpleNamespace(
            verify_token=lambda *_a, **_k: SimpleNamespace(
                user_id=_USER_ID, token_type="user"
            )
        ),
    )
    monkeypatch.setattr(
        auth_middleware,
        "get_token_info",
        lambda *_a, **_k: SimpleNamespace(user_id=_USER_ID, token_type="user"),
    )

    media_serving._media_metadata_cache.clear()
    media_serving._media_response_meta_cache.clear()
    media_serving._media_body_cache.clear()

    app = FastAPI()
    media_serving.register_attachment_route(app)
    route = next(
        r
        for r in app.routes
        if getattr(r, "path", "") == "/api/v1/media/attachments/{filename:path}"
    )
    response = asyncio.run(route.endpoint(_FILENAME, _request()))
    body = asyncio.run(_collect(response.body_iterator))
    return response, body


def test_authenticated_attachment_cacheable_response_varies_on_identity(
    monkeypatch,
):
    response, body = _serve_secret(monkeypatch)

    # Non-vacuity: the real handler served the secret-bearing PNG body behind
    # the token/per-file access gate, not an error or an empty response.
    assert response.status_code == 200
    assert _SECRET in body, body[:80]

    cache_control = str(response.headers.get("cache-control", "")).lower()
    if "max-age" in cache_control:
        vary = {
            token.strip().lower()
            for token in str(response.headers.get("vary", "")).split(",")
        }
        assert "authorization" in vary and "cookie" in vary, (
            "a per-user attachment that carries max-age must vary on both "
            "Authorization and Cookie so a shared cache keyed only by path "
            f"cannot replay one user's bytes to another; got Vary: {sorted(vary)}"
        )
    else:
        # The stricter safe policy: a credential-gated attachment is not
        # cacheable at all. Both outcomes keep private bytes out of a shared
        # cache; only a positive lifetime needs identity in the cache key.
        assert "no-store" in cache_control, (
            "a per-user attachment response must either carry max-age with "
            "identity Vary headers or forbid caching entirely; got "
            f"{cache_control!r}"
        )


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


def test_committed_attachment_source_pins_identity_vary():
    """Pin the fix in the committed tree so a stale stage cannot revert it."""
    blob = _committed_blob()
    vary_lines = [line for line in blob.splitlines() if '"Vary"' in line]
    assert vary_lines, "the attachment route must emit an explicit Vary header"
    vary = " ".join(vary_lines).lower()
    assert "authorization" in vary and "cookie" in vary, (
        "committed attachment Vary must include Authorization and Cookie"
    )
