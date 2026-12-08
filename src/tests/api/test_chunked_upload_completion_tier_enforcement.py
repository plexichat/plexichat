"""Regression: chunked-upload completion enforces the current tier cap on the
assembled bytes, through the real upload sink.

A chunked session's size is fixed when the session is created, but the account
tier can change while chunks are in flight (or the session can predate the
tier gate entirely). Completion therefore re-resolves the cap and must apply
it to the bytes it actually streams -- not merely forward ``tier_limit`` to a
sink that could ignore it.

These tests wire the route to a real ``MediaManager`` so a mocked sink that
accepts ``tier_limit`` without enforcing it cannot make them pass.
"""

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from src.api.routes import media as media_routes

pytestmark = [pytest.mark.asyncio]

_CAP = 4096
_USER_ID = 7


def _user() -> SimpleNamespace:
    return SimpleNamespace(user_id=_USER_ID)


def _session(temp_path, total_size: int) -> SimpleNamespace:
    return SimpleNamespace(
        id="sess-tier",
        temp_path=str(temp_path),
        total_size=total_size,
        filename="payload.dat",
        content_type="application/octet-stream",
        chunk_size=1024,
        total_chunks=1,
        expires_at=1,
    )


def _wire(monkeypatch, media_manager, cap, session):
    """Point the route at ``session``, a real MediaManager sink and ``cap``."""
    cancelled = []
    monkeypatch.setattr(media_routes, "_tier_upload_limit", lambda user_id: cap)
    monkeypatch.setattr(
        "src.core.media.complete_upload_session_stream",
        lambda session_id, user_id: session,
    )
    monkeypatch.setattr(
        "src.core.media.cancel_upload_session",
        lambda session_id, user_id: cancelled.append((session_id, user_id)) or True,
    )
    monkeypatch.setattr(
        "src.core.media.upload_stream",
        lambda **kwargs: media_manager.upload_stream(**kwargs),
    )
    return cancelled


async def test_completion_rejects_assembled_bytes_over_downgraded_tier(
    monkeypatch, media_manager, tmp_path
):
    """A session created under a higher tier must not complete after a
    downgrade: the cap is re-resolved and applied to the assembled bytes."""
    payload = tmp_path / "payload.dat"
    payload.write_bytes(b"x" * (_CAP * 2))
    cancelled = _wire(monkeypatch, media_manager, _CAP, _session(payload, _CAP * 2))

    with pytest.raises(HTTPException) as exc_info:
        await media_routes.complete_upload_session("sess-tier", _user())

    assert exc_info.value.status_code == 413
    error = exc_info.value.detail["error"]
    assert error["code"] == 413
    assert error["limit_bytes"] == _CAP
    assert error["requested_bytes"] == _CAP * 2
    # The redeemed session is still cleaned up on the rejection path.
    assert cancelled == [("sess-tier", _USER_ID)]


async def test_completion_accepts_assembled_bytes_exactly_at_tier(
    monkeypatch, media_manager, tmp_path
):
    """The cap is inclusive: exactly ``cap`` bytes complete successfully."""
    payload = tmp_path / "payload.dat"
    payload.write_bytes(b"x" * _CAP)
    cancelled = _wire(monkeypatch, media_manager, _CAP, _session(payload, _CAP))

    response = await media_routes.complete_upload_session("sess-tier", _user())

    assert response.success is True
    assert response.size == _CAP
    assert cancelled == [("sess-tier", _USER_ID)]


async def test_completion_rejects_one_byte_over_tier(
    monkeypatch, media_manager, tmp_path
):
    payload = tmp_path / "payload.dat"
    payload.write_bytes(b"x" * (_CAP + 1))
    _wire(monkeypatch, media_manager, _CAP, _session(payload, _CAP + 1))

    with pytest.raises(HTTPException) as exc_info:
        await media_routes.complete_upload_session("sess-tier", _user())

    assert exc_info.value.status_code == 413
