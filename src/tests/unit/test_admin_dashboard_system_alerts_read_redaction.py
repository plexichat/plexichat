"""Regression: admin system-alerts feed redacts stored alert details on read.

``GET /admin/dashboard/system-alerts`` emitted ``details`` and ``target_path``
straight from ``system_alerts``. Both columns are stored free text: approval
rejection reasons, cross-worker exception strings and jump-to paths are written
verbatim by ``record_system_alert``, so a credential pasted into any of them
reached an admin holding ``metrics.read`` -- including rows written before
write-time scrubbing landed. Pin read-time ``redact_secrets`` on both fields so
a canary secret never leaks through this listing read.
"""

from __future__ import annotations

import asyncio
import inspect
from types import SimpleNamespace
from typing import cast
from unittest.mock import patch

from fastapi import Request

import src.api as api
from src.api.routes.admin import dashboard

pytestmark = None

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is the shape redact_secrets' inline rule matches, so the
# fixtures are genuinely leaky rather than bare random strings.
_CANARY_DETAILS = f'{{"reason": "rejected; password={_SECRET}"}}'
_CANARY_PATH = f"/admin/alerts?token={_SECRET}"


def _req() -> Request:
    return cast(Request, SimpleNamespace())


class _FakeDB:
    """Both row shapes the handler supports: mapping rows and tuple rows."""

    def fetch_all(self, sql, params=()):
        return [
            {
                "id": 1,
                "source": "approvals",
                "event_type": "approval_rejected",
                "severity": "warning",
                "details": _CANARY_DETAILS,
                "target_path": _CANARY_PATH,
                "created_at": 1_700_000_000,
            },
            (
                2,
                "cross_worker",
                "disconnected",
                "error",
                _CANARY_DETAILS,
                _CANARY_PATH,
                1_700_000_001,
            ),
        ]


def _call():
    return asyncio.run(
        dashboard.get_system_alerts(
            _req(), limit=50, hours=24, source=None, severity=None
        )
    )


def test_system_alerts_redact_details_and_target_path_at_read_time(monkeypatch):
    monkeypatch.setattr(dashboard, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(dashboard, "require_admin_permission", lambda r, p: 1)
    # Bypass the short-TTL summary cache so the handler itself is exercised.
    monkeypatch.setattr(
        dashboard, "get_or_compute", lambda ns, params, producer, ttl: producer()
    )

    with patch.object(api, "get_db", return_value=_FakeDB()):
        payload = _call()

    # Non-vacuity: both row shapes came back and really carried the canary.
    assert len(payload["entries"]) == 2
    assert _SECRET in _CANARY_DETAILS
    assert _SECRET in _CANARY_PATH

    for entry in payload["entries"]:
        assert _SECRET not in repr(entry), entry
        assert "REDACTED" in entry["details"], entry["details"]
        assert "REDACTED" in entry["target_path"], entry["target_path"]
        # Non-free-text fields survive unchanged.
        assert entry["id"] in (1, 2)
        assert entry["created_at"] in (1_700_000_000, 1_700_000_001)


def test_system_alerts_routes_both_free_text_fields_through_redact_secrets():
    """Structural ratchet: the handler must keep scrubbing both fields."""
    src = inspect.getsource(dashboard.get_system_alerts)
    # Two fields x two row shapes (mapping rows and tuple rows).
    assert src.count("redact_secrets(") == 4
