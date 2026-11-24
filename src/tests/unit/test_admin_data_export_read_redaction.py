"""Regression: admin DSAR data-export reads redact stored free text on read.

``GET /admin/data-export`` and ``GET /admin/data-export/{id}`` both serve
``dsar_requests.denial_reason`` and ``dsar_requests.error_message`` straight
from storage via ``_serialize_request``. Write-time scrubbing only protects
rows written after it landed; a historically-unredacted row can still carry a
pasted credential. Pin read-time ``redact_secrets`` on those two free-text
columns so a canary secret never reaches either admin response.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

import src.api as api
from src.api.routes.admin import data_export

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is exactly the shape redact_secrets' inline rule matches; it
# makes the fixture genuinely leaky rather than relying on a bare random string.
_DENIAL_CANARY = f"denied because password={_SECRET}"
_ERROR_CANARY = f"worker failed token={_SECRET}"

_TEXT_FIELDS = ("denial_reason", "error_message")


def _row():
    return {
        "id": 42,
        "user_id": 100,
        "status": "denied",
        "requested_at": 1700000000000,
        "completed_at": 1700000001000,
        "expires_at": 1700100000000,
        "format": "json",
        "storage_backend": "local",
        "file_size_bytes": 0,
        "admin_id": 7,
        "denial_reason": _DENIAL_CANARY,
        "error_message": _ERROR_CANARY,
        # Internal-only columns must stay out of the response (projection pin).
        "storage_path": "/srv/exports/internal",
        "checksum": "deadbeef",
        "metadata": "{}",
    }


class _DetailDB:
    """DB double for the detail read's bounded projection query."""

    def __init__(self, row):
        self._row = row

    def fetch_one(self, query, params=None):
        return dict(self._row)


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _call_list(monkeypatch, rows):
    monkeypatch.setattr(data_export, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(data_export, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(
        data_export,
        "get_admin_requests",
        lambda **_kwargs: [dict(row) for row in rows],
    )
    return asyncio.run(data_export.list_data_exports(_req(), limit=50, offset=0))


def _call_detail(monkeypatch, row):
    monkeypatch.setattr(data_export, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(data_export, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(api, "get_db", lambda: _DetailDB(row))
    return asyncio.run(data_export.get_data_export(_req(), 42))


def test_list_data_exports_redacts_stored_secrets_at_read_time(monkeypatch):
    row = _row()
    # Non-vacuity: the row really carries the canary in the exact free-text
    # columns this endpoint serves, in a form redact_secrets recognises.
    for field in _TEXT_FIELDS:
        assert _SECRET in row[field]

    result = _call_list(monkeypatch, [row])

    items = result["items"]
    assert len(items) == 1  # the row really came back (not vacuous)
    serialized = json.dumps(items)
    assert _SECRET not in serialized, serialized
    # Non-secret shape/values survive the scrub.
    assert items[0]["id"] == "42"
    assert items[0]["user_id"] == "100"
    assert items[0]["status"] == "denied"
    # Redacted text keeps its non-secret prefix for reviewer context.
    assert "denied because" in items[0]["denial_reason"]
    assert "worker failed" in items[0]["error_message"]
    # Internal-only columns are still not served.
    assert "storage_path" not in items[0]


def test_get_data_export_redacts_stored_secrets_at_read_time(monkeypatch):
    row = _row()
    for field in _TEXT_FIELDS:
        assert _SECRET in row[field]

    result = _call_detail(monkeypatch, row)

    assert result["id"] == "42"  # the row really came back (not vacuous)
    serialized = json.dumps(result)
    assert _SECRET not in serialized, serialized
    assert "denied because" in result["denial_reason"]
    assert "worker failed" in result["error_message"]
    assert "storage_path" not in result


def test_data_export_reads_route_through_redacting_serializer():
    """Structural ratchet: both reads must keep using the scrubbed serializer."""
    serializer = inspect.getsource(data_export._serialize_request)
    assert "redact_secrets" in serializer
    assert "_RESPONSE_TEXT_FIELDS" in serializer
    assert set(data_export._RESPONSE_TEXT_FIELDS) == set(_TEXT_FIELDS)
    for handler in (data_export.list_data_exports, data_export.get_data_export):
        assert "_serialize_request" in inspect.getsource(handler)
