"""SEC-148: moderator report siblings must redact free text on read.

``GET /admin/reports`` (and the report-detail endpoint) route ``reason``,
``details``, ``message_content`` and ``admin_notes`` through ``redact_secrets``
on read. The sibling message-report, user-report and hash-report lists returned
those same stored columns verbatim, so a credential pasted into a legacy row
reached any admin with ``reports.read``. These canaries are non-vacuous: the
fixtures genuinely carry the secret and fail on the unpatched handlers.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

import src.core.admin as core_admin
from src.api.routes.admin import moderation


pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-sec148"
_CANARY = "SEC148_CANARY"
_CREATED = 1_700_000_000_000


def _req() -> Request:
    return cast(Request, SimpleNamespace())


class _Reports:
    def __init__(self, rows):
        self._rows = rows

    def get_message_reports(self, status_filter=None, limit=50, offset=0):
        return self._rows

    def get_user_reports(self, status_filter=None, limit=50, offset=0):
        return self._rows


def _message_row():
    return SimpleNamespace(
        id=1,
        message_id=2,
        channel_id=3,
        server_id=None,
        reporter_id=4,
        reported_user_id=5,
        reason=f"please review password={_SECRET}",
        category="spam",
        details=f"context token={_SECRET}",
        message_content=f"body api_key={_SECRET}",
        status="pending",
        reported_at=_CREATED,
        reviewed_at=None,
        reviewed_by=None,
        admin_notes=f"note secret={_SECRET}",
        action_taken=None,
    )


def _user_row():
    return SimpleNamespace(
        id=1,
        reported_user_id=5,
        reporter_id=4,
        reason=f"please review password={_SECRET}",
        category="spam",
        details=f"context token={_SECRET}",
        evidence_message_ids=[6],
        status="pending",
        reported_at=_CREATED,
        reviewed_at=None,
        reviewed_by=None,
        admin_notes=f"note secret={_SECRET}",
        action_taken=None,
    )


def _hash_row():
    return SimpleNamespace(
        id=1,
        hash_value="a" * 64,
        phash_value=None,
        reporter_id=4,
        reporter_username=None,
        reason=f"please review password={_SECRET}",
        details=f"context token={_SECRET}",
        status="pending",
        reported_at=_CREATED,
        reviewed_at=None,
        reviewed_by=None,
        admin_notes=f"note secret={_SECRET}",
        uploader_id=None,
        message_id=None,
        attachment_url=None,
        block_uploader=False,
    )


def _gate(monkeypatch):
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, s: 1)


def _read_messages(monkeypatch, rows):
    _gate(monkeypatch)
    monkeypatch.setattr(moderation, "_get_reports_module", lambda: _Reports(rows))
    return asyncio.run(moderation.get_message_reports(_req(), None, 50, 0))


def _read_users(monkeypatch, rows):
    _gate(monkeypatch)
    monkeypatch.setattr(moderation, "_get_reports_module", lambda: _Reports(rows))
    return asyncio.run(moderation.get_user_reports(_req(), None, 50, 0))


def _read_hashes(monkeypatch, rows):
    _gate(monkeypatch)
    monkeypatch.setattr(
        core_admin, "get_hash_reports", lambda status, limit, offset: rows
    )
    return asyncio.run(moderation.get_hash_reports(_req(), None, 50, 0))


def test_message_report_list_redacts_free_text(monkeypatch):
    row = _message_row()
    assert _SECRET in row.message_content, "canary fixture must be genuinely leaky"
    out = _read_messages(monkeypatch, [row])
    blob = json.dumps([item.model_dump() for item in out])
    assert _SECRET not in blob, f"{_CANARY}: message report echoed a secret"
    assert "please review" in out[0].reason
    assert "[REDACTED]" in out[0].details


def test_user_report_list_redacts_free_text(monkeypatch):
    row = _user_row()
    assert _SECRET in row.details, "canary fixture must be genuinely leaky"
    out = _read_users(monkeypatch, [row])
    blob = json.dumps([item.model_dump() for item in out])
    assert _SECRET not in blob, f"{_CANARY}: user report echoed a secret"
    assert "[REDACTED]" in out[0].admin_notes


def test_hash_report_list_redacts_free_text(monkeypatch):
    row = _hash_row()
    assert _SECRET in row.reason, "canary fixture must be genuinely leaky"
    out = _read_hashes(monkeypatch, [row])
    blob = json.dumps([item.model_dump() for item in out])
    assert _SECRET not in blob, f"{_CANARY}: hash report echoed a secret"
    assert "[REDACTED]" in out[0].details
