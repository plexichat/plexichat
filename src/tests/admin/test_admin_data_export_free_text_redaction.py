"""Admin DSAR data-export reads must redact stored free text on read.

``dsar_requests.denial_reason`` is free text typed by an admin when rejecting
a request; ``dsar_requests.error_message`` is the raw ``str(exc)`` of a failed
generation. Neither is scrubbed at write time, so a historical row can carry a
credential that write-time scrubbing never saw. ``_serialize_request`` is the
one serializer behind the list, detail and generate responses, and it emitted
both fields verbatim to every admin holding ``data_export.read``.

These tests plant canaries in the exact shape the shared scrubber recognizes,
prove the row really reaches the response (non-vacuous), and assert the secret
is gone while the surrounding reviewer context survives.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import cast

from fastapi import Request

import src.api as api
from src.api.routes.admin import data_export as routes

SECRET = "s3cr3t-do-not-leak"
DENIAL = f"denied after review password={SECRET}"
ERROR = f"worker failed token={SECRET}"


def _row(**overrides):
    row = {
        "id": 42,
        "user_id": 100,
        "status": "denied",
        "requested_at": 1700000000000,
        "completed_at": None,
        "expires_at": None,
        "format": "json",
        "storage_backend": "local",
        "file_size_bytes": None,
        "admin_id": 7,
        "denial_reason": DENIAL,
        "error_message": ERROR,
        # Internal-only columns must stay out of the response.
        "storage_path": "/srv/exports/internal",
        "checksum": "deadbeef",
        "metadata": "{}",
    }
    row.update(overrides)
    return row


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def test_serializer_redacts_free_text_but_keeps_shape():
    # Non-vacuity: the fixture really carries the canary in both fields.
    assert SECRET in DENIAL and SECRET in ERROR

    result = routes._serialize_request(_row())

    assert SECRET not in repr(result), repr(result)
    assert "denied after review" in result["denial_reason"]
    assert "worker failed" in result["error_message"]
    # Non-secret shape/values survive the scrub.
    assert result["id"] == "42"
    assert result["user_id"] == "100"
    assert result["status"] == "denied"
    assert "storage_path" not in result


def test_list_response_redacts_stored_secrets(monkeypatch):
    monkeypatch.setattr(routes, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(routes, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(routes, "get_admin_requests", lambda **k: [_row()])

    result = asyncio.run(routes.list_data_exports(_req(), limit=50, offset=0))

    items = result["items"]
    assert len(items) == 1
    item = items[0]
    assert SECRET not in repr(item), repr(item)
    assert "denied after review" in item["denial_reason"]
    assert "worker failed" in item["error_message"]


class _DetailDB:
    def __init__(self, row):
        self._row = row

    def fetch_one(self, query, params=None):
        return dict(self._row)


def test_detail_response_redacts_stored_secrets(monkeypatch):
    monkeypatch.setattr(routes, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(routes, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(api, "get_db", lambda: _DetailDB(_row()))

    result = asyncio.run(routes.get_data_export(_req(), 42))

    assert result["id"] == "42"  # the row really came back (not vacuous)
    assert SECRET not in repr(result), repr(result)
    assert "denied after review" in result["denial_reason"]
    assert "worker failed" in result["error_message"]
    assert "storage_path" not in result
