"""Regression: admin moderator report-list redacts evidence-link secrets.

``GET /admin/reports`` (``get_enhanced_reports``) serves ``reports.evidence_ids``,
a JSON-encoded list of evidence URLs. Submission rejects credentials in a URL
authority but a token in a query string survives validation. The report detail
read redacts that column, but the moderator list returned it verbatim, so a
pasted credential in a legacy row reached every admin with ``reports.read``.
Pin the list to the same read-time guard.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

import src.api as api
from src.api.routes.admin import _summary_cache, moderation

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-evidence-token-sec106b"
_EVIDENCE = f"https://example.invalid/shot?api_key={_SECRET}"


def _row():
    return {
        "id": 1,
        "reporter_id": 10,
        "report_type": "message",
        "target_id": 20,
        "reason": "spam",
        "category": "spam",
        "details": None,
        "message_content": None,
        "evidence_ids": json.dumps([_EVIDENCE]),
        "evidence_urls": json.dumps([_EVIDENCE]),
        "admin_notes": None,
        "resolution": None,
        "reported_user_id": 20,
        "status": "open",
        "priority": "medium",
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
    return asyncio.run(moderation.get_enhanced_reports(req, None, 50, 0))


@pytest.mark.parametrize("field", ("evidence_ids", "evidence_urls"))
def test_moderator_report_list_redacts_evidence_link_secrets(monkeypatch, field):
    row = _row()
    assert _SECRET in row[field], "canary must be genuinely leaky"

    result = _call(monkeypatch, row)
    emitted = json.dumps(result["items"], ensure_ascii=False)
    assert _SECRET not in emitted, emitted
    assert "example.invalid" in emitted, emitted
    assert result["total"] == 1


def test_report_list_text_fields_cover_evidence_columns():
    assert "evidence_ids" in moderation._REPORT_TEXT_FIELDS
    assert "evidence_urls" in moderation._REPORT_TEXT_FIELDS
