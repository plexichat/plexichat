"""Cross-worker tuning audit read must redact stored free text on read.

GET /api/v1/admin/dashboard/cross-worker-tuning/audit reads the same
admin_audit_log as the /admin/audit/logs endpoint. The sibling list route
scrubs ``details`` (and ``ip_address``) with ``redact_secrets``, but this
audit read emitted the stored free-text ``details`` verbatim to every admin
holding ``admin.audit.read``. Pin the read-time scrub, including legacy rows.
"""

from __future__ import annotations

import asyncio
import inspect
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

import src.api as api
from src.api.routes.admin import dashboard

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-sec144"
_DETAILS = f"tuning applied token={_SECRET}"
_IP = "203.0.113.7"
_CREATED = 1_700_000_000_000


def _req() -> Request:
    return cast(Request, SimpleNamespace())


class _AuditDB:
    def __init__(self, rows):
        self._rows = rows

    def fetch_all(self, query, params=None):
        return list(self._rows)


def _read(monkeypatch, rows):
    monkeypatch.setattr(dashboard, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(dashboard, "require_admin_permission", lambda request, scope: 1)
    monkeypatch.setattr(api, "get_db", lambda: _AuditDB(rows))
    return asyncio.run(dashboard.get_cross_worker_tuning_audit(_req(), limit=20))


def test_dict_row_redacts_stored_details(monkeypatch):
    rows = [
        {
            "id": 7,
            "admin_id": 1,
            "username": "admin",
            "details": _DETAILS,
            "ip_address": _IP,
            "status": "success",
            "created_at": _CREATED,
        }
    ]
    # Non-vacuous canary: the stored row really carries the credential.
    assert _SECRET in rows[0]["details"]
    entry = _read(monkeypatch, rows)["entries"][0]
    assert _SECRET not in entry["details"]
    assert "[REDACTED]" in entry["details"]
    assert entry["id"] == 7
    assert entry["created_at"] == _CREATED


def test_tuple_row_redacts_stored_details(monkeypatch):
    rows = [(7, 1, "admin", _DETAILS, _IP, "success", _CREATED)]
    entry = _read(monkeypatch, rows)["entries"][0]
    assert _SECRET not in entry["details"]
    assert "[REDACTED]" in entry["details"]


def test_handler_keeps_read_time_redaction():
    source = inspect.getsource(dashboard.get_cross_worker_tuning_audit)
    assert "redact_secrets" in source
    assert '"details": redact_secrets(' in source
