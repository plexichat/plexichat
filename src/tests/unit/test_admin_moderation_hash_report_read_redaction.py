"""Regression: admin hash-report reads redact stored free text on read.

``GET /admin/hash-reports`` serves ``hash_reports.reason``, ``details`` and
``admin_notes`` straight from storage through ``HashReportResponse``.  A
historically-unredacted row can still carry a pasted credential -- write-time
scrubbing only protects rows written after it landed.  Pin read-time
``redact_secrets`` on those free-text columns so a canary secret never reaches
an authorized reviewer through this list endpoint.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

import src.core.admin as admin_core
from src.api.routes.admin import moderation

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is exactly the shape redact_secrets' inline rule matches, so
# the fixture is genuinely leaky rather than a bare random string.
_CANARY = f"spam reason password={_SECRET}"

_TEXT_FIELDS = ("reason", "details", "admin_notes")


def _report():
    return SimpleNamespace(
        id=42,
        hash_value="a" * 64,
        phash_value=None,
        reporter_id=100,
        reporter_username="reporter",
        reason=_CANARY,
        details=_CANARY,
        status="pending",
        reported_at=1700000000000,
        reviewed_at=None,
        reviewed_by=None,
        admin_notes=_CANARY,
        uploader_id=200,
        message_id=300,
        attachment_url=None,
        block_uploader=False,
    )


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _call(monkeypatch, rows):
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(admin_core, "get_hash_reports", lambda *a, **kw: list(rows))
    return asyncio.run(moderation.get_hash_reports(_req()))


def test_get_hash_reports_redacts_stored_secrets_at_read_time(monkeypatch):
    report = _report()
    # Non-vacuity: the row really carries the canary in the free-text columns
    # this endpoint serves, in a form redact_secrets recognises.
    for field in _TEXT_FIELDS:
        assert _SECRET in getattr(report, field)

    result = _call(monkeypatch, [report])

    assert len(result) == 1  # the row really came back (not vacuous)
    item = result[0].model_dump()
    serialized = json.dumps(item)
    assert _SECRET not in serialized, serialized
    for field in _TEXT_FIELDS:
        assert item[field] != _CANARY, field
        # Redacted text keeps its non-secret prefix for reviewer context.
        assert "spam reason" in item[field], field
    # Non-free-text fields survive unchanged.
    assert item["id"] == "42"
    assert item["reporter_id"] == "100"
    assert item["hash_value"] == "a" * 64


def test_hash_reports_read_routes_through_redacting_serializer():
    """Structural ratchet: the handler must keep using the scrubbed serializer."""
    serializer = inspect.getsource(moderation._hash_report_to_response)
    assert "redact_secrets" in serializer
    assert "_MESSAGE_REPORT_TEXT_FIELDS" in serializer
    assert set(moderation._MESSAGE_REPORT_TEXT_FIELDS) >= set(_TEXT_FIELDS)
    assert "_hash_report_to_response" in inspect.getsource(
        moderation.get_hash_reports
    )
