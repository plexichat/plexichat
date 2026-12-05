"""Regression: admin message-report reads redact stored free text on read.

``GET /admin/message-reports`` serves ``message_reports.reason``, ``details``,
``message_content`` and ``admin_notes`` straight from storage through
``_message_report_to_response``. Write-time scrubbing only protects rows
written after it landed; a historically-unredacted row can still carry a
pasted credential. Pin read-time ``redact_secrets`` on those free-text columns
so a canary secret never reaches the admin response.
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
from src.api.routes.admin import moderation

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is exactly the shape redact_secrets' inline rule matches; it
# makes the fixture genuinely leaky rather than relying on a bare random string.
_CANARY = f"spam reason password={_SECRET}"

_TEXT_FIELDS = ("reason", "details", "message_content", "admin_notes")


def _report():
    return SimpleNamespace(
        id=42,
        message_id=900,
        channel_id=700,
        server_id=600,
        reporter_id=100,
        reported_user_id=200,
        reason=_CANARY,
        category="spam",
        details=_CANARY,
        message_content=_CANARY,
        status="pending",
        reported_at=1700000000000,
        reviewed_at=None,
        reviewed_by=None,
        admin_notes=_CANARY,
        action_taken=None,
    )


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _call(monkeypatch, reports_module):
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(api, "get_reports", lambda: reports_module)
    return asyncio.run(moderation.get_message_reports(_req()))


class _ReportsModule:
    def __init__(self, rows):
        self._rows = rows

    def get_message_reports(self, status_filter, limit, offset):
        return list(self._rows)


def test_get_message_reports_redacts_stored_secrets_at_read_time(monkeypatch):
    report = _report()
    # Non-vacuity: the row really carries the canary in the exact free-text
    # columns this endpoint serves, in a form redact_secrets recognises.
    for field in _TEXT_FIELDS:
        assert _SECRET in getattr(report, field)

    result = _call(monkeypatch, _ReportsModule([report]))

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


def test_message_reports_read_routes_through_redacting_serializer():
    """Structural ratchet: the handler must keep using the scrubbed serializer."""
    serializer = inspect.getsource(moderation._message_report_to_response)
    assert "redact_secrets" in serializer
    assert "_MESSAGE_REPORT_TEXT_FIELDS" in serializer
    assert set(moderation._MESSAGE_REPORT_TEXT_FIELDS) >= set(_TEXT_FIELDS)
    assert "_message_report_to_response" in inspect.getsource(
        moderation.get_message_reports
    )
