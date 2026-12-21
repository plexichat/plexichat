"""DSAR export downloads must hand the socket bounded chunks.

Iterating a raw binary stream goes through ``readline()``: a ZIP archive (or
one long JSON string value) can go megabytes without a newline, so the old
``for chunk in raw_stream`` loop buffered the WHOLE object as a single chunk
before the ASGI server saw a byte. Every concurrent download then pinned its
entire export in memory, and a slow client had nothing to push back on.

The download must read in fixed-size pieces (the same 64 KiB bound media
serving already uses), so at most one chunk is alive per request and the
threadpool iterator applies backpressure between sends.
"""

import asyncio
import inspect
import io
import time

import pytest

import src.api as api
import src.api.routes.users.dsar as dsar_route
from src.api.middleware.authentication import TokenInfo
from src.core.auth.models import AccountType

pytestmark = [pytest.mark.unit]

# Mirrors _streaming.DEFAULT_CHUNK_SIZE / _EXPORT_CHUNK_BYTES.
CHUNK_CEILING = 64 * 1024
EXPORT_BYTES = 4 * 1024 * 1024
REQUEST_ID = 12345
USER_ID = 7


def _token(uid):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


def _call(method, **kwargs):
    result = method(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


class _PushStream:
    """Read-only, non-seekable stream shaped like an S3 body or decrypted gen."""

    def __init__(self, data):
        self._buf = io.BytesIO(data)
        self.read_sizes = []
        self.closed = False

    def read(self, n=-1):
        self.read_sizes.append(n)
        return self._buf.read(n)

    def close(self):
        self.closed = True


def _download(monkeypatch, stream, size, marks):
    class _FakeGenerator:
        def __init__(self, db=None):
            pass

        def retrieve_stream(self, storage_path):
            return stream, size

    # The route imports ExportFormatGenerator inside the handler, so patching
    # the module attribute is what the late import resolves.
    monkeypatch.setattr(
        "src.core.dsar.export_formats.ExportFormatGenerator", _FakeGenerator
    )
    monkeypatch.setattr(api, "get_db", lambda: object())
    monkeypatch.setattr(
        dsar_route,
        "get_request_status",
        lambda rid, uid: {"status": "ready", "expires_at": int(time.time()) + 3600},
    )
    monkeypatch.setattr(
        dsar_route,
        "get_export_file",
        lambda rid, uid: {
            "storage_path": "dsar/2026/12/dsar_12345.zip",
            "format": "zip",
            "checksum": "abc",
        },
    )
    monkeypatch.setattr(dsar_route, "dsar_export_expired", lambda expires: False)
    monkeypatch.setattr(
        dsar_route,
        "mark_export_downloaded",
        lambda rid, uid: marks.append((rid, uid)),
    )
    return dsar_route.DataExportMixin().download_data_export(
        request_id=str(REQUEST_ID), current_user=_token(USER_ID)
    )


def _drain(response):
    async def _collect():
        return [bytes(chunk) async for chunk in response.body_iterator]

    return asyncio.run(_collect())


def test_seekable_export_download_yields_bounded_chunks(monkeypatch):
    # BytesIO has no newline bytes: plain iteration hands back the whole export
    # as one "line", which is exactly the old unbounded behaviour.
    stream = io.BytesIO(b"\x00" * EXPORT_BYTES)
    marks = []

    response = _call(
        _download,
        monkeypatch=monkeypatch,
        stream=stream,
        size=EXPORT_BYTES,
        marks=marks,
    )

    assert response.status_code == 200
    chunks = _drain(response)

    assert sum(len(chunk) for chunk in chunks) == EXPORT_BYTES
    assert max(len(chunk) for chunk in chunks) <= CHUNK_CEILING
    assert len(chunks) >= EXPORT_BYTES // CHUNK_CEILING
    # The source is released once the body is consumed, and the one-shot
    # download marker fires only after every byte was handed to the socket.
    assert stream.closed
    assert marks == [(REQUEST_ID, USER_ID)]


def test_push_stream_export_download_reads_bounded_sizes(monkeypatch):
    # S3 bodies and the encrypted-media adapter are read-only push streams:
    # they must be consumed through bounded read() calls, never readline().
    stream = _PushStream(b"\x00" * EXPORT_BYTES)
    marks = []

    response = _call(
        _download,
        monkeypatch=monkeypatch,
        stream=stream,
        size=EXPORT_BYTES,
        marks=marks,
    )

    assert response.status_code == 200
    chunks = _drain(response)

    assert sum(len(chunk) for chunk in chunks) == EXPORT_BYTES
    assert max(len(chunk) for chunk in chunks) <= CHUNK_CEILING
    # Every read asked for at most one bounded chunk (a -1 read would be the
    # whole-body buffer this test exists to forbid).
    assert stream.read_sizes
    assert max(stream.read_sizes) <= CHUNK_CEILING
    assert stream.closed
    assert marks == [(REQUEST_ID, USER_ID)]
