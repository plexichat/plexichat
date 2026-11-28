"""Regression: the admin enhanced-report list redacts stored free text on read.

``GET /admin/reports`` (``get_enhanced_reports``) returns a page straight from
the ``reports`` table.  Write-time scrubbing only protects rows written after it
landed; a historically-unredacted row can still carry a pasted credential in
``reason`` / ``details`` / ``message_content`` / ``admin_notes`` /
``resolution``.  The handler only ran ``_safe_label`` (a control-character
strip) over ``status``/``category`` and returned the free-text body verbatim.
Pin read-time ``redact_secrets`` on every free-text column so a canary secret
never reaches the moderator response.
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

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is exactly the shape redact_secrets' inline rule matches; it
# makes the fixture genuinely leaky rather than relying on a bare random string.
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
    def begin_transaction(self):
        import contextlib

        return contextlib.nullcontext(self)

    def rollback(self):
        pass

    def commit(self):
        pass

    """DB double returning one pre-populated report row."""

    def __init__(self, row):
        self._row = row

    def fetch_all(self, query, params=None):
        if "FROM reports" in query:
            return [self._row]
        return []  # auth_users username enrichment — no users needed here


def _call(monkeypatch, row):
    # Each call uses a fresh DB double (unique cache key); clear anyway so the
    # test is independent of any earlier warm in this interpreter.
    _summary_cache.clear("reports_page")
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(api, "get_db", lambda: _DB(row))
    req = cast(Request, SimpleNamespace())
    return asyncio.run(
        moderation.get_enhanced_reports(req, status_filter=None, limit=50, offset=0)
    )


def test_admin_reports_redact_stored_secrets_at_read_time(monkeypatch):
    row = _row()
    # Non-vacuity: the fixture really carries the canary in the exact free-text
    # columns the endpoint serves, in a form redact_secrets recognises.
    for field in _TEXT_FIELDS:
        assert _SECRET in row[field]

    result = _call(monkeypatch, row)

    items = result["items"]
    assert len(items) == 1  # the row really came back (not vacuous)
    serialized = json.dumps(items)
    assert _SECRET not in serialized, serialized
    # Non-secret shape/values survive the scrub.
    assert items[0]["id"] == 1
    assert items[0]["status"] == "open"
    assert items[0]["reporter_id"] == 10
    assert items[0]["category"] == "spam"
    assert result["total"] == 1
    # Redacted text keeps its non-secret prefix for reviewer context.
    assert "please review" in items[0]["reason"]


def test_admin_reports_handler_invokes_redaction():
    """Structural ratchet: a future writer must keep the read-time scrub."""
    handler = inspect.getsource(moderation.get_enhanced_reports)
    helper = inspect.getsource(moderation._scrub_report_item)
    assert "_scrub_report_item" in handler
    assert "redact_secrets" in helper
