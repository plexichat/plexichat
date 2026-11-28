"""Streaming body-cap regression for the PlexiSum workbook file upload.

``POST /suite/sum/workbooks/{id}/file`` used to declare a Pydantic body model
whose ``content`` field carried a base64 blob (up to 70 MB). FastAPI buffered
the whole JSON document via ``request.body()`` before the route's encoded-size
ceiling could run, so a multi-gigabyte body was fully materialised in memory
first. The route now reads through ``read_body_capped`` and validates with
``model_validate_json``; these tests drive a streaming request and prove it
aborts at the first over-limit chunk instead of draining the payload, and
that malformed JSON surfaces as a clean 400.
"""

import asyncio

import pytest
from fastapi import HTTPException, Request

import src.api.routes.suite.sum as sum_pkg
from src.api.routes.suite.sum import files as files_route


def _streaming_request(chunks, *, content_type=b"application/json"):
    """Build a Starlette request whose body arrives in explicit chunks."""
    delivered = []

    async def receive():
        if len(delivered) >= len(chunks):
            payload, more = b"", False
        else:
            payload, more = chunks[len(delivered)], True
        delivered.append(payload)
        return {"type": "http.request", "body": payload, "more_body": more}

    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/suite/sum/workbooks/1/file",
            "headers": [(b"content-type", content_type)],
            "query_string": b"",
        },
        receive,
    )
    return request, delivered


def test_upload_caps_http_body_before_buffering(monkeypatch):
    """An over-limit streaming body aborts early instead of being buffered."""
    monkeypatch.setattr(files_route, "MAX_UPLOAD_ENCODED_LEN", 128)
    monkeypatch.setattr(files_route, "_SUM_BODY_JSON_OVERHEAD", 64)
    # HTTP body ceiling = 128 + 64 = 192 bytes.

    chunks = [b"x" * 64] * 20
    request, delivered = _streaming_request(chunks)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            files_route.upload_file(
                request=request, workbook_id="1", current_user=None
            )
        )
    assert exc.value.status_code == 413
    # Three 64-byte chunks reach the ceiling exactly; the fourth crosses it
    # and aborts. The remaining body is never requested at all.
    assert len(delivered) == 4


def test_upload_rejects_malformed_json_cleanly():
    """A bounded but invalid JSON body surfaces as a clean 400."""
    request, delivered = _streaming_request([b"{not json"])

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            files_route.upload_file(
                request=request, workbook_id="1", current_user=None
            )
        )
    assert exc.value.status_code == 400
    # One data chunk plus the stream's terminating empty chunk: the body is
    # small enough to read fully, so validation (not the cap) produces the 400.
    assert len(delivered) == 2


def test_upload_accepts_valid_bounded_body(monkeypatch):
    """Non-vacuous control: a legitimate bounded upload still reaches the manager."""
    import base64
    import types

    seen = []

    class FakeManager:
        def upload_file(self, user_id, workbook_id, raw, base_revision):
            seen.append((user_id, workbook_id, raw, base_revision))
            return {
                "workbook_id": 1,
                "revision": 1,
                "size": len(raw),
                "checksum": "abc",
            }

    monkeypatch.setattr(sum_pkg, "_manager", lambda: FakeManager())
    content = base64.b64encode(b"sqlite bytes").decode("ascii")
    payload = ('{"content": "%s", "base_revision": 0}' % content).encode()
    request, _ = _streaming_request([payload])

    result = asyncio.run(
        files_route.upload_file(
            request=request,
            workbook_id="1",
            current_user=types.SimpleNamespace(user_id=7),
        )
    )
    assert seen == [(7, 1, b"sqlite bytes", 0)]
    assert result.size == len(b"sqlite bytes")
