"""Attachment GET and HEAD routes must register distinct operation IDs.

A single ``api_route(..., methods=["GET", "HEAD"])`` gives both OpenAPI
operations the same ``operation_id`` (FastAPI derives it per route, not per
method), so schema generation emits ``UserWarning: Duplicate Operation ID
...``. Both methods must stay registered and carry distinct IDs.
"""

from __future__ import annotations

import warnings

from fastapi import FastAPI

from src.api import media_serving

_ATTACHMENT_PATH = "/api/v1/media/attachments/{filename:path}"


def _attachment_app() -> FastAPI:
    app = FastAPI()
    media_serving.register_attachment_route(app)
    return app


def test_attachment_get_and_head_register_with_distinct_operation_ids():
    app = _attachment_app()
    routes = [
        route
        for route in app.routes
        if getattr(route, "path", None) == _ATTACHMENT_PATH
    ]
    assert len(routes) == 2

    by_method = {next(iter(route.methods)): route for route in routes}
    assert set(by_method) == {"GET", "HEAD"}
    assert by_method["GET"].operation_id != by_method["HEAD"].operation_id


def test_attachment_openapi_has_unique_operation_ids_without_warning():
    app = _attachment_app()
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        schema = app.openapi()

    duplicates = [
        str(warning.message)
        for warning in caught
        if "Duplicate Operation ID" in str(warning.message)
    ]
    assert duplicates == []

    operations = schema["paths"]["/api/v1/media/attachments/{filename}"]
    assert {"get", "head"} <= set(operations)
    assert operations["get"]["operationId"] != operations["head"]["operationId"]
