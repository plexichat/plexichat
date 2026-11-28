"""Canary: admin telemetry reads must scrub stored endpoint/method labels.

``admin/dashboard.py`` already runs the same ``telemetry.get_endpoint_stats()``
rows through its ``_safe_label`` normaliser. The telemetry read and export
routes used to emit those same stored free-text columns verbatim, so a control
character in a request path reached the admin client (and a spreadsheet cell).
Every serialization branch is pinned here: stats JSON, export JSON, CSV, TXT.
"""

import csv
import io
from types import SimpleNamespace
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.routes.admin import telemetry as telemetry_routes
from src.api.routes.admin import dashboard as dashboard_routes
from src.core import telemetry as telemetry_core


# ESC (C0) plus U+2028/U+2029 line separators: the exact class of characters
# the dashboard sibling strips from these columns before emitting them.
_POISON_ENDPOINT = "/api/v1/\x1bv1/secret\u2028admin"
_POISON_METHOD = "G\x1bET\u2029"
_CLEAN_ENDPOINT = "/api/v1/v1/secretadmin"
_CLEAN_METHOD = "GET"


def _stat():
    return SimpleNamespace(
        endpoint=_POISON_ENDPOINT,
        method=_POISON_METHOD,
        count=3,
        avg_response_time_ms=12.5,
        min_response_time_ms=10.0,
        max_response_time_ms=15.0,
        p50_response_time_ms=12.0,
        p95_response_time_ms=15.0,
        p99_response_time_ms=15.0,
        error_rate=0.0,
        error_count=0,
        avg_queries=2.0,
        avg_query_time_ms=1.0,
    )


def _client():
    app = FastAPI()
    app.include_router(telemetry_routes.router, prefix="/api/v1/admin")
    client = TestClient(app)
    patchers = (
        patch.object(telemetry_routes, "check_host_restriction"),
        patch.object(telemetry_routes, "require_admin_permission", return_value=1),
        patch.object(telemetry_core, "is_setup", return_value=True),
        patch.object(telemetry_core, "get_endpoint_stats", return_value=[_stat()]),
    )
    for patcher in patchers:
        patcher.start()
    return client, patchers


def _stop(patchers):
    for patcher in reversed(patchers):
        patcher.stop()


def test_helper_matches_dashboard_sibling_semantics():
    assert telemetry_routes._safe_label(_POISON_ENDPOINT) == _CLEAN_ENDPOINT
    assert telemetry_routes._safe_label(_POISON_METHOD) == _CLEAN_METHOD
    assert telemetry_routes._safe_label(
        _POISON_ENDPOINT
    ) == dashboard_routes._safe_label(_POISON_ENDPOINT)
    assert telemetry_routes._safe_label(None) is None


def test_stats_branch_scrubs_stored_labels():
    client, patchers = _client()
    try:
        response = client.get("/api/v1/admin/telemetry/stats?hours=1")
        assert response.status_code == 200, response.text
        item = response.json()["stats"][0]
        assert item["endpoint"] == _CLEAN_ENDPOINT, item
        assert item["method"] == _CLEAN_METHOD, item
    finally:
        _stop(patchers)


def test_export_json_branch_scrubs_stored_labels():
    client, patchers = _client()
    try:
        response = client.get("/api/v1/admin/telemetry/export?format=json&hours=1")
        assert response.status_code == 200, response.text
        item = response.json()["stats"][0]
        assert item["endpoint"] == _CLEAN_ENDPOINT, item
        assert item["method"] == _CLEAN_METHOD, item
    finally:
        _stop(patchers)


def test_export_csv_branch_scrubs_stored_labels():
    client, patchers = _client()
    try:
        response = client.get("/api/v1/admin/telemetry/export?format=csv&hours=1")
        assert response.status_code == 200, response.text
        rows = list(csv.reader(io.StringIO(response.text)))
        assert len(rows) == 2, rows
        assert rows[1][0] == _CLEAN_ENDPOINT, rows[1]
        assert rows[1][1] == _CLEAN_METHOD, rows[1]
    finally:
        _stop(patchers)


def test_export_txt_branch_scrubs_stored_labels():
    client, patchers = _client()
    try:
        response = client.get("/api/v1/admin/telemetry/export?format=txt&hours=1")
        assert response.status_code == 200, response.text
        assert _CLEAN_ENDPOINT in response.text, response.text
        assert _POISON_ENDPOINT not in response.text
        for forbidden in ("\x1b", "\u2028", "\u2029"):
            assert forbidden not in response.text, repr(forbidden)
    finally:
        _stop(patchers)
