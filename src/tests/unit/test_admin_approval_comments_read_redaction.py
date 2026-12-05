"""Regression: admin approval-comment reads redact stored free text on read.

``GET /admin/approvals/{id}/comments`` serves ``admin_approval_comments.comment``
straight from storage.  Write-time scrubbing can only protect rows written after
it landed; an older row can still carry a pasted credential.  The handler must
run ``redact_secrets`` over the stored comment before it reaches the response.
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
from src.api.routes.admin import approvals

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is a shape redact_secrets' inline rule matches, so the fixture
# is genuinely leaky rather than relying on a bare random string.
_CANARY = f"please review password={_SECRET}"


class _DB:
    """DB double returning one pre-populated approval-comment row."""

    def __init__(self, row):
        self._row = row

    def fetch_all(self, query, params=None):
        if "FROM admin_approval_comments" in query:
            return [self._row]
        return []


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _call(monkeypatch, row):
    monkeypatch.setattr(approvals, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(approvals, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(api, "get_db", lambda: _DB(row))
    return asyncio.run(approvals.get_approval_comments(_req(), 1, limit=200, offset=0))


def test_admin_approval_comments_redact_stored_secrets_at_read_time(monkeypatch):
    row = {
        "id": 2,
        "approval_id": 1,
        "admin_id": 3,
        "comment": _CANARY,
        "created_at": 1700000000000,
    }
    # Non-vacuity: the fixture row really carries the canary in the exact field
    # this endpoint serves, in a form redact_secrets recognises.
    assert _SECRET in row["comment"]

    result = _call(monkeypatch, row)

    assert result["approval_id"] == "1"
    assert len(result["comments"]) == 1  # the row really came back (not vacuous)
    serialized = json.dumps(result)
    assert _SECRET not in serialized, serialized
    # Non-secret shape/values survive the scrub.
    assert result["comments"][0]["id"] == "2"
    assert result["comments"][0]["admin_id"] == "3"
    assert "please review" in result["comments"][0]["comment"]


def test_get_approval_comments_invokes_redaction():
    """Structural ratchet: a future writer must keep the read-time scrub."""
    source = inspect.getsource(approvals.get_approval_comments)
    assert "redact_secrets" in source
