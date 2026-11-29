"""Stash file upload must not block the event loop on media I/O.

``POST /suite/stash/upload`` is an ``async def`` route, but ``media.upload_file``
is synchronous and performs filesystem/DB work. Calling it directly used to pin
the event loop for the whole upload, stalling every other request on the worker.
The other upload routes (``api/routes/media.py``) already offload equivalent
work with ``starlette.concurrency.run_in_threadpool``; this pins the same shape
for Stash.
"""

import asyncio
import base64
import threading
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import Request

from src.api.routes.suite.stash import uploads as uploads_route
from src.api.schemas.stash import StashFileUploadRequest

pytestmark = pytest.mark.unit


def test_stash_upload_runs_media_upload_off_event_loop_thread():
    """The blocking media.upload_file call happens on a worker thread."""
    loop_thread = threading.current_thread()
    observed = {}

    class FakeMedia:
        def upload_file(self, user_id, file_data, filename, content_type):
            observed["thread"] = threading.current_thread()
            observed["args"] = (user_id, file_data, filename, content_type)
            return SimpleNamespace(
                file_id=42, size=len(file_data), content_type=content_type
            )

    created = {}

    class FakeManager:
        def create_item(self, user_id, **kwargs):
            created["user_id"] = user_id
            created["kwargs"] = kwargs
            return {"id": 1, "item_type": "file", **kwargs}

    body = StashFileUploadRequest(
        title="Uploaded notes",
        filename="notes.txt",
        content=base64.b64encode(b"hello").decode("ascii"),
        content_type="text/plain",
    )
    # The route takes a streaming ``Request`` (so it can cap the HTTP body
    # before buffering base64); hand it a real one carrying the serialized
    # model instead of the bare Pydantic object.
    raw_body = body.model_dump_json().encode("utf-8")

    async def receive():
        return {"type": "http.request", "body": raw_body, "more_body": False}

    request = Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/suite/stash/upload",
            "headers": [(b"content-type", b"application/json")],
            "query_string": b"",
        },
        receive,
    )
    current_user = SimpleNamespace(user_id=7)

    with patch.object(uploads_route.api, "get_media", return_value=FakeMedia()):
        with patch.object(uploads_route, "_manager", return_value=FakeManager()):
            with patch.object(
                uploads_route, "_item_response", side_effect=lambda item: item
            ):
                result = asyncio.run(uploads_route.upload_file(request, current_user))

    assert observed, "media.upload_file was never called"
    assert observed["thread"] is not loop_thread, (
        "media.upload_file ran on the event loop thread; the route must "
        "offload it with run_in_threadpool"
    )
    assert observed["args"] == (7, b"hello", "notes.txt", "text/plain")
    assert created["user_id"] == 7
    assert created["kwargs"]["media_object_id"] == "42"
    assert created["kwargs"]["metadata"] == {
        "size": 5,
        "content_type": "text/plain",
    }
    assert result["id"] == 1
