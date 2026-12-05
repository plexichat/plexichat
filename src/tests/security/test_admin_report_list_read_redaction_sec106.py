"""Regression: admin moderator report-list JSON redacts stored free text.

``GET /admin/reports`` (``get_enhanced_reports``) returned rows straight from
``reports``: only ``status``/``category`` were control-stripped via
``_safe_label`` while ``reason``/``details``/``message_content``/
``admin_notes``/``resolution`` leaked a pasted credential from a legacy row.
The sibling report-detail endpoint already redacts the same columns with
``redact_secrets``; pin the list to the same read-time guard.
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
from src.api.routes.admin import _summary_cache, moderation

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-sec106"
_CANARY = f"please review password={_SECRET}"
_TEXT_FIELDS = ("reason", "details", "message_content", "admin_notes", "resolution")


def _row():
    return {
        "id": 1,
        "reporter_id": 10,
        "report_type": "message",
        "target_id": 20,
        "reason": _CANARY,
        "category": "spam",
        "details": f"context token={_SECRET}",
        "message_content": f"body api_key={_SECRET}",
        "admin_notes": f"note secret={_SECRET}",
        "resolution": f"resolution password={_SECRET}",
        "reported_user_id": 20,
        "status": "open",
        "priority": "medium",
        "assigned_to": None,
        "reviewed_by": None,
        "created_at": 1700000000000,
        "updated_at": 1700000000000,
        "_report_total": 1,
    }


class _DB:
    def __init__(self, row):
        self._row = row

    def fetch_all(self, query, params=None):
        if "FROM reports" in query:
            return [self._row]
        return []


def _call(monkeypatch, row):
    _summary_cache.clear("reports_page")
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(api, "get_db", lambda: _DB(row))
    req = cast(Request, SimpleNamespace())
    return asyncio.run(
        moderation.get_enhanced_reports(req, status_filter=None, limit=50, offset=0)
    )


def test_moderator_report_list_redacts_legacy_secrets(monkeypatch):
    row = _row()
    for field in _TEXT_FIELDS:
        assert _SECRET in row[field], "canary fixture must be genuinely leaky"

    result = _call(monkeypatch, row)
    items = result["items"]
    assert len(items) == 1
    serialized = json.dumps(items)
    assert _SECRET not in serialized, serialized
    assert items[0]["status"] == "open"
    assert items[0]["category"] == "spam"
    assert items[0]["reporter_id"] == 10
    assert result["total"] == 1
    assert "please review" in items[0]["reason"]


def test_moderator_report_list_keeps_redaction_ratchet():
    handler = inspect.getsource(moderation.get_enhanced_reports)
    helper = inspect.getsource(moderation._scrub_report_item)
    assert "_scrub_report_item" in handler
    assert "redact_secrets" in helper
