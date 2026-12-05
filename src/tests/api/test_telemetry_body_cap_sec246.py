"""SEC-246: the telemetry flush body cap must bind BEFORE JSON decoding.

``POST /telemetry/response-times`` declared ``TelemetrySubmission`` as a
FastAPI body parameter, so the framework called ``request.json()`` and built
the whole Python object graph before the route's trailing ``read_body_capped``
could reject it. The sibling ``/telemetry/csp-report`` route caps its stream
first. An oversized flush must now get a clean 413 from the bounded reader.
"""

from __future__ import annotations

import json

import pytest

from src.api.routes.telemetry import _MAX_TELEMETRY_BODY_BYTES

ENDPOINT = "/api/v1/telemetry/response-times"
pytestmark = pytest.mark.unit


def _flush(n: int) -> bytes:
    entry = {
        "endpoint": "/users/@me",
        "method": "GET",
        "response_time_ms": 1,
        "status_code": 200,
    }
    return json.dumps({"entries": [entry] * n}).encode("utf-8")


def test_oversized_flush_is_413_before_parse(test_client):
    body = _flush(4000)
    assert len(body) > _MAX_TELEMETRY_BODY_BYTES
    response = test_client.post(
        ENDPOINT, content=body, headers={"content-type": "application/json"}
    )
    assert response.status_code == 413, response.text[:200]
    assert response.json()["error"]["code"] == 413


def test_normal_flush_is_not_413(test_client):
    response = test_client.post(ENDPOINT, json={"entries": []})
    assert response.status_code != 413, response.text[:200]
    assert response.status_code in (200, 400)
