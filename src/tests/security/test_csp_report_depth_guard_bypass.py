"""Pin: the public CSP report sink must not bypass the JSON depth guard.

``JSONDepthGuardMiddleware`` only scans requests whose Content-Type is
``application/json`` or ``*+json``.  ``POST /api/v1/telemetry/csp-report`` is
unauthenticated, streams its raw body and calls ``json.loads`` on it *whatever*
the Content-Type (browsers send ``application/csp-report``), then recursively
walks the decoded object in ``_sanitize_csp_report``.  A ~60 KiB body of nested
``[`` therefore skips the middleware's structural ceilings and drives the C
JSON scanner into a deep recursion.  The route must apply the same
``scan_json_depth`` ceilings itself, before decoding.
"""

from __future__ import annotations

import json

import pytest

from src.api.json_depth_guard import MAX_JSON_NESTING_DEPTH
from src.api.routes.telemetry import _MAX_CSP_REPORT_BYTES

CSP_ENDPOINT = "/api/v1/telemetry/csp-report"

# ~60 KiB: under the route's byte cap, so only the structural guard can be
# responsible for a 413.  Far past the 64-level decoder-safe nesting ceiling.
_DEEP_DEPTH = 60_000
_DEEP_BODY = b"[" * _DEEP_DEPTH


def test_deep_payload_is_below_the_byte_cap():
    # Guards against a vacuous test: if the body were rejected merely for size,
    # this test would pass even without the depth-guard fix.
    assert len(_DEEP_BODY) < _MAX_CSP_REPORT_BYTES
    assert _DEEP_DEPTH > MAX_JSON_NESTING_DEPTH


@pytest.mark.parametrize(
    "content_type",
    ["application/csp-report", "multipart/form-data; boundary=----X"],
)
def test_deep_csp_report_is_rejected_before_json_loads(test_client, content_type):
    response = test_client.post(
        CSP_ENDPOINT,
        content=_DEEP_BODY,
        headers={"content-type": content_type},
    )
    assert response.status_code == 413, response.text[:200]
    error = response.json()["error"]
    assert error["code"] == 413
    assert error["max_depth"] == MAX_JSON_NESTING_DEPTH


def test_shallow_csp_report_is_still_accepted(test_client):
    # Non-vacuous control: a normal, shallow browser report must reach the
    # handler unchanged and still get its normal 204 response.
    report = {
        "csp-report": {
            "document-uri": "https://app.example.com/page",
            "blocked-uri": "https://cdn.example.com/a.js?token=SECRET",
            "violated-directive": "script-src 'self'",
            "status-code": 403,
        }
    }
    response = test_client.post(
        CSP_ENDPOINT,
        content=json.dumps(report).encode(),
        headers={"content-type": "application/csp-report"},
    )
    assert response.status_code == 204, response.text[:200]


def test_brackets_and_commas_inside_a_script_sample_do_not_trip_the_guard(
    test_client,
):
    # The scanner is string-aware: a long quoted script-sample full of brackets
    # and commas is a single string, not thousands of nested containers.
    report = {
        "csp-report": {
            "script-sample": ",".join("[" * 8 for _ in range(2_000)),
            "blocked-uri": "https://cdn.example.com/a.js",
        }
    }
    response = test_client.post(
        CSP_ENDPOINT,
        content=json.dumps(report).encode(),
        headers={"content-type": "application/csp-report"},
    )
    assert response.status_code == 204, response.text[:200]
