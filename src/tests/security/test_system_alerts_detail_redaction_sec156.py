"""System-alerts admin read must redact stored free text on read.

GET /api/v1/admin/dashboard/system-alerts reads the ``system_alerts`` metrics
table and emitted the free-text ``details`` column verbatim. The sibling read
in the same module (GET .../cross-worker-tuning/audit) already scrubs its
free-text ``details`` with ``redact_secrets``. Pin the read-time scrub on both
serialization branches of the alerts feed.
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

_SECRET = "s3cr3t-do-not-leak-sec156"
_DETAILS = f"alert token={_SECRET}"
_CREATED = 1_700_000_000_000


def _req() -> Request:
    return cast(Request, SimpleNamespace())


class _AlertsDB:
    def __init__(self, rows):
        self._rows = rows

    def fetch_all(self, query, params=None):
        return list(self._rows)


def _read(monkeypatch, rows):
    monkeypatch.setattr(dashboard, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(dashboard, "require_admin_permission", lambda request, scope: 1)
    monkeypatch.setattr(api, "get_db", lambda: _AlertsDB(rows))
    monkeypatch.setattr(
        dashboard, "get_or_compute", lambda ns, key, loader, ttl: loader()
    )
    return asyncio.run(dashboard.get_system_alerts(_req(), limit=20, hours=24))


def test_dict_row_redacts_stored_details(monkeypatch):
    rows = [
        {
            "id": 7,
            "source": "db",
            "event_type": "pool",
            "severity": "warn",
            "details": _DETAILS,
            "target_path": "/api/v1/x",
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
    rows = [(7, "db", "pool", "warn", _DETAILS, "/api/v1/x", _CREATED)]
    # Non-vacuous canary: the tuple row really carries the credential too.
    assert _SECRET in rows[0][4]
    entry = _read(monkeypatch, rows)["entries"][0]
    assert _SECRET not in entry["details"]
    assert "[REDACTED]" in entry["details"]


def test_handler_redacts_both_serialization_branches():
    source = inspect.getsource(dashboard.get_system_alerts)
    assert source.count('"details": redact_secrets(') == 2
