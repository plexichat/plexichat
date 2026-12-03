"""Chunk-upload failures must not echo raw exception text to clients.

The chunked-upload manager puts ``f"Write failed: {e}"`` into
``ChunkUploadResult.error`` when a streamed write fails, and the route copied
that field verbatim into ``ChunkUploadResponse.error``. A filesystem/driver
exception there carries an internal path (and can embed SQL/DSN fragments),
readable by any authenticated uploader (CWE-209). The detail belongs in the
server log only; clients get a stable, non-sensitive value.
"""

import asyncio
from types import SimpleNamespace

import pytest

import src.api.routes.media as media_route
from src.api.schemas.media import ChunkUploadResponse
from src.core.media.chunked import ChunkUploadResult

pytestmark = [pytest.mark.unit, pytest.mark.security]

CANARY = (
    "[Errno 13] Permission denied: "
    "'/srv/plexichat/internal/uploads/sess-123/chunk-0' "
    "SELECT * FROM media_upload_sessions WHERE id = ? "
    "postgresql://svc:Sup3rSecret@db.internal/plexichat"
)
SAFE = "Chunk upload failed"


class _Stream:
    def seek(self, _offset):
        return 0


def _result(error):
    return ChunkUploadResult(
        success=False,
        session_id="sess-123",
        chunk_index=0,
        uploaded_chunks=0,
        total_chunks=2,
        progress_percent=0.0,
        is_complete=False,
        error=error,
    )


def _user():
    return SimpleNamespace(user_id=7)


def _call():
    return asyncio.run(
        media_route.upload_chunk(
            session_id="sess-123",
            chunk_index=0,
            chunk_checksum=None,
            file=SimpleNamespace(file=_Stream()),
            user=_user(),
        )
    )


@pytest.fixture
def wired(monkeypatch):
    monkeypatch.setattr(
        "src.core.media.upload_chunk_stream",
        lambda **_kwargs: _result(f"Write failed: {CANARY}"),
    )


def test_chunk_upload_does_not_echo_raw_write_exception(wired):
    resp = _call()
    assert isinstance(resp, ChunkUploadResponse)
    assert resp.success is False
    # Scalar assertions: stable client value only, no raw exception detail.
    assert resp.error == SAFE
    assert CANARY not in str(resp.model_dump())


def test_chunk_upload_without_error_keeps_none(monkeypatch):
    monkeypatch.setattr(
        "src.core.media.upload_chunk_stream",
        lambda **_kwargs: _result(None),
    )
    assert _call().error is None
