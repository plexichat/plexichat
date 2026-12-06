"""SEC-217: admin report reads must scrub stored free-text columns.

``GET /admin/message-reports`` and ``GET /admin/user-reports`` copied the
stored ``reports.category`` and ``action_taken`` columns verbatim into their
responses. The sibling ``GET /admin/reports`` normalises ``category`` with
``_safe_label`` and redacts secrets in it, and the report-detail read redacts
the same columns with ``redact_secrets``. A credential or bidi character in a
legacy row therefore reached any admin with ``reports.read``. The canaries
below are genuinely leaky and fail on the unpatched serializers.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

from src.api.routes.admin import moderation

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-sec217"
# Bidi override sits OUTSIDE the key=value span so redact_secrets leaves it
# behind; only the sibling _safe_label normalizer removes it.
_CATEGORY = "spam\u202e password=" + _SECRET
_CREATED = 1_700_000_000_000
_COMMON = dict(
    id=1,
    reporter_id=4,
    reported_user_id=5,
    reason="review requested",
    category=_CATEGORY,
    details="context only",
    status="pending",
    reported_at=_CREATED,
    reviewed_at=None,
    reviewed_by=None,
    admin_notes="none",
    action_taken="warned token=" + _SECRET,
)


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _message_row():
    return SimpleNamespace(
        **_COMMON,
        message_id=2,
        channel_id=3,
        server_id=None,
        message_content="body only",
    )


def _user_row():
    return SimpleNamespace(**_COMMON, evidence_message_ids=[6])


class _Reports:
    def __init__(self, rows):
        self._rows = rows

    def get_message_reports(self, status_filter=None, limit=50, offset=0):
        return self._rows

    def get_user_reports(self, status_filter=None, limit=50, offset=0):
        return self._rows


def _read(monkeypatch, rows, name):
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(moderation, "_get_reports_module", lambda: _Reports(rows))
    return asyncio.run(getattr(moderation, name)(_req(), None, 50, 0))


@pytest.mark.parametrize(
    "name,row_factory",
    [
        ("get_message_reports", _message_row),
        ("get_user_reports", _user_row),
    ],
)
def test_report_read_scrubs_stored_category(monkeypatch, name, row_factory):
    row = row_factory()
    assert _SECRET in row.category, "canary fixture must be genuinely leaky"
    assert _SECRET in row.action_taken, "canary fixture must be genuinely leaky"
    out = _read(monkeypatch, [row], name)
    blob = json.dumps([item.model_dump() for item in out], ensure_ascii=False)
    assert _SECRET not in blob, f"{name} echoed a stored secret"
    assert "\u202e" not in blob, f"{name} echoed a bidi control character"
    assert "spam" in out[0].category
    assert "[REDACTED]" in out[0].category
    assert "[REDACTED]" in (out[0].action_taken or "")


def test_both_report_serializers_use_the_read_time_guard():
    for fn in (
        moderation._message_report_to_response,
        moderation._user_report_to_response,
    ):
        source = inspect.getsource(fn)
        assert '"category": _safe_label(redact_secrets(report.category))' in source
        assert '"action_taken": redact_secrets(report.action_taken)' in source
