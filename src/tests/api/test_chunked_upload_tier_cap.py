"""Regression: the chunked-upload media path enforces the per-user tier cap.

The direct attachment route applies ``_get_upload_limit(user_id)`` server-side
(a crafted client can skip the client-side pre-check). The chunked-upload
endpoints (``POST /media/upload/session`` and ``POST /media/upload/complete``)
feed the same ``upload_stream`` sink but never passed the tier limit, so a
low-tier account could create a session up to the (looser) per-category media
limit and store a file above its tier's ``max_file_size_mb`` cap.

These tests drive the route functions directly, mirroring
``src/tests/api/test_attachment_tier_cap.py``.
"""

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from src.api.routes import media as media_routes
from src.api.schemas.media import ChunkedUploadSessionRequest
from src.core.media.exceptions import StorageQuotaExceededError

pytestmark = [pytest.mark.asyncio]

_LIMIT = 1024 * 1024


def _user(user_id: int = 7) -> SimpleNamespace:
    return SimpleNamespace(user_id=user_id)


@pytest.fixture(autouse=True)
def _pin_tier_limit(monkeypatch):
    """Pin the per-user cap so the test does not depend on tier config."""
    # ``raising=False`` so the pre-fix tree fails on behaviour, not on setup.
    monkeypatch.setattr(
        media_routes, "_tier_upload_limit", lambda user_id: _LIMIT, raising=False
    )


def _session(temp_path: str | None = None, total_size: int = 1) -> SimpleNamespace:
    return SimpleNamespace(
        id="sess-1",
        temp_path=temp_path,
        total_size=total_size,
        filename="payload.bin",
        content_type="application/octet-stream",
        chunk_size=1024,
        total_chunks=1,
        expires_at=1,
    )


async def test_create_session_rejects_declared_size_over_tier(monkeypatch):
    called = []
    monkeypatch.setattr(
        "src.core.media.create_upload_session",
        lambda **kwargs: called.append(kwargs) or _session(),
    )
    request = ChunkedUploadSessionRequest(
        filename="big.mp4", content_type="video/mp4", total_size=_LIMIT + 1
    )

    with pytest.raises(HTTPException) as exc_info:
        await media_routes.create_upload_session(request, _user())

    assert exc_info.value.status_code == 413
    # The oversized session must never be created (it would pre-allocate the
    # sparse temp file up to the per-category limit).
    assert called == []


async def test_create_session_allows_declared_size_within_tier(monkeypatch):
    monkeypatch.setattr(
        "src.core.media.create_upload_session", lambda **kwargs: _session()
    )
    request = ChunkedUploadSessionRequest(
        filename="ok.png", content_type="image/png", total_size=_LIMIT
    )

    response = await media_routes.create_upload_session(request, _user())

    assert response.session_id == "sess-1"


async def test_completion_passes_tier_limit_to_stream_sink(monkeypatch, tmp_path):
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"x")
    monkeypatch.setattr(
        "src.core.media.complete_upload_session_stream",
        lambda session_id, user_id: _session(str(payload)),
    )
    monkeypatch.setattr(
        "src.core.media.cancel_upload_session", lambda session_id, user_id: True
    )
    seen = {}

    def _fake_upload_stream(**kwargs):
        seen.update(kwargs)
        return SimpleNamespace()

    monkeypatch.setattr("src.core.media.upload_stream", _fake_upload_stream)

    response = await media_routes.complete_upload_session("sess-1", _user())

    assert response.success is True
    assert seen["tier_limit"] == _LIMIT


async def test_completion_maps_tier_exceeded_to_413_and_cleans_up(
    monkeypatch, tmp_path
):
    payload = tmp_path / "payload.bin"
    payload.write_bytes(b"x")
    monkeypatch.setattr(
        "src.core.media.complete_upload_session_stream",
        lambda session_id, user_id: _session(str(payload)),
    )
    cancelled = []
    monkeypatch.setattr(
        "src.core.media.cancel_upload_session",
        lambda session_id, user_id: cancelled.append((session_id, user_id)) or True,
    )

    def _rejecting_upload_stream(**kwargs):
        raise StorageQuotaExceededError(
            "File exceeds the maximum upload size for your account",
            limit_bytes=_LIMIT,
            requested_bytes=_LIMIT + 1,
        )

    monkeypatch.setattr("src.core.media.upload_stream", _rejecting_upload_stream)

    with pytest.raises(HTTPException) as exc_info:
        await media_routes.complete_upload_session("sess-1", _user())

    assert exc_info.value.status_code == 413
    assert exc_info.value.detail["error"]["code"] == 413
    # The redeemed session/temp file is still cleaned up on the error path.
    assert cancelled == [("sess-1", 7)]
