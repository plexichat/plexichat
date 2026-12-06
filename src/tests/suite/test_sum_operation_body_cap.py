"""Streaming body-cap regression for the PlexiSum cell-operation route.

``POST /suite/sum/workbooks/{id}/sheets/{sheet_id}/operations`` used to declare
``SumCellOperationRequest`` (whose ``cells`` field carries a list of up to 2000
dicts) as a FastAPI body parameter. FastAPI buffered the whole JSON document via
``request.body()`` before the manager's cell-count/value-length ceilings could
run, so a multi-gigabyte body was fully materialised in memory first. The route
now reads through ``read_body_capped`` and validates with ``model_validate_json``;
these tests drive a streaming request and prove it aborts at the first
over-limit chunk instead of draining the payload, and that malformed JSON
surfaces as a clean 400.
"""

import asyncio

import pytest
from fastapi import HTTPException, Request

import src.api.routes.suite.sum as sum_pkg
from src.api.routes.suite.sum import operations as operations_route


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
            "path": "/api/v1/suite/sum/workbooks/1/sheets/1/operations",
            "headers": [(b"content-type", content_type)],
            "query_string": b"",
        },
        receive,
    )
    return request, delivered


def test_operation_caps_http_body_before_buffering(monkeypatch):
    """An over-limit streaming body aborts early instead of being buffered."""
    monkeypatch.setattr(operations_route, "MAX_OPERATION_BODY_BYTES", 192)
    # HTTP body ceiling = 192 bytes.

    chunks = [b"x" * 64] * 20
    request, delivered = _streaming_request(chunks)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            operations_route.apply_operation(
                request=request, workbook_id="1", sheet_id="1", current_user=None
            )
        )
    assert exc.value.status_code == 413
    # Three 64-byte chunks reach the ceiling exactly; the fourth crosses it
    # and aborts. The remaining body is never requested at all.
    assert len(delivered) == 4
    assert len(delivered) < len(chunks)


def test_operation_rejects_malformed_json_cleanly():
    """A bounded but invalid JSON body surfaces as a clean 400."""
    request, delivered = _streaming_request([b"{not json"])

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            operations_route.apply_operation(
                request=request, workbook_id="1", sheet_id="1", current_user=None
            )
        )
    assert exc.value.status_code == 400
    # One data chunk plus the terminating empty chunk: the body is small
    # enough to read fully, so validation (not the cap) produces the 400.
    assert len(delivered) == 2


def test_operation_accepts_valid_bounded_body(monkeypatch):
    """Non-vacuous control: a legitimate bounded operation reaches the manager."""
    import types

    seen = []

    class FakeManager:
        def apply_operation(
            self,
            user_id,
            workbook_id,
            sheet_id,
            operation_id,
            operation_type,
            base_revision,
            cells,
        ):
            seen.append((user_id, workbook_id, sheet_id, operation_id, cells))
            return {"operation_id": operation_id, "revision": base_revision + 1}

    monkeypatch.setattr(sum_pkg, "_manager", lambda: FakeManager())
    payload = (
        b'{"operation_id": "op-1", "operation_type": "set_cell", '
        b'"base_revision": 1, "cells": [{"row": 0, "column": 0, "value": "x"}]}'
    )
    request, _ = _streaming_request([payload])

    result = asyncio.run(
        operations_route.apply_operation(
            request=request,
            workbook_id="1",
            sheet_id="1",
            current_user=types.SimpleNamespace(user_id=7),
        )
    )
    assert len(seen) == 1
    assert seen[0][0] == 7
    assert seen[0][1] == 1
    assert seen[0][2] == 1
    assert seen[0][3] == "op-1"
    assert len(seen[0][4]) == 1
    assert result.operation_id == "op-1"
    assert result.revision == 2
