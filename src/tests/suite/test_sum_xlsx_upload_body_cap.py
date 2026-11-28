"""Streaming body-cap regression for the PlexiSum XLSX import.

``POST /suite/sum/workbooks/{id}/sheets/{sheet_id}/xlsx`` used to declare
``SumXlsxImportRequest`` (whose ``content`` field carries a base64 XLSX blob up
to 70 MB) as a FastAPI body parameter. FastAPI buffered the whole JSON document
via ``request.body()`` before the route's encoded-size ceiling could run, so a
multi-gigabyte body was fully materialised in memory first. The route now reads
through ``read_body_capped`` and validates with ``model_validate_json``; these
tests drive a streaming request and prove it aborts at the first over-limit
chunk instead of draining the payload, and that malformed JSON surfaces as a
clean 400.
"""

import asyncio

import pytest
from fastapi import HTTPException, Request

import src.api.routes.suite.sum as sum_pkg
from src.api.routes.suite.sum import xlsx as xlsx_route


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
            "path": "/api/v1/suite/sum/workbooks/1/sheets/1/xlsx",
            "headers": [(b"content-type", content_type)],
            "query_string": b"",
        },
        receive,
    )
    return request, delivered


def test_import_caps_http_body_before_buffering(monkeypatch):
    """An over-limit streaming body aborts early instead of being buffered."""
    monkeypatch.setattr(xlsx_route, "MAX_XLSX_UPLOAD_ENCODED_LEN", 128)
    monkeypatch.setattr(xlsx_route, "_XLSX_BODY_JSON_OVERHEAD", 64)
    # HTTP body ceiling = 128 + 64 = 192 bytes.

    chunks = [b"x" * 64] * 20
    request, delivered = _streaming_request(chunks)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            xlsx_route.import_xlsx(
                request=request, workbook_id="1", sheet_id="1", current_user=None
            )
        )
    assert exc.value.status_code == 413
    # Three 64-byte chunks reach the ceiling exactly; the fourth crosses it
    # and aborts. The remaining body is never requested at all.
    assert len(delivered) == 4


def test_import_rejects_malformed_json_cleanly():
    """A bounded but invalid JSON body surfaces as a clean 400."""
    request, delivered = _streaming_request([b"{not json"])

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            xlsx_route.import_xlsx(
                request=request, workbook_id="1", sheet_id="1", current_user=None
            )
        )
    assert exc.value.status_code == 400
    # One data chunk plus the stream's terminating empty chunk: the body is
    # small enough to read fully, so validation (not the cap) produces the 400.
    assert len(delivered) == 2


def test_import_accepts_valid_bounded_body(monkeypatch):
    """Non-vacuous control: a legitimate bounded import still reaches the manager."""
    import base64
    import types

    seen = []

    class FakeManager:
        def import_xlsx(
            self, user_id, workbook_id, sheet_id, content_b64, base_revision
        ):
            seen.append((user_id, workbook_id, sheet_id, content_b64, base_revision))
            return {
                "operation_id": "xlsx-import-1",
                "revision": 1,
                "rows": 2,
                "cells": 4,
            }

    monkeypatch.setattr(sum_pkg, "_manager", lambda: FakeManager())
    content = base64.b64encode(b"xlsx bytes").decode("ascii")
    payload = ('{"content": "%s", "base_revision": 0}' % content).encode()
    request, _ = _streaming_request([payload])

    result = asyncio.run(
        xlsx_route.import_xlsx(
            request=request,
            workbook_id="1",
            sheet_id="1",
            current_user=types.SimpleNamespace(user_id=7),
        )
    )
    assert seen == [(7, 1, 1, content, 0)]
    assert result.operation_id == "xlsx-import-1"
    assert result.cells == 4
