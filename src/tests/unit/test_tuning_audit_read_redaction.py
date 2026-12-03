"""Regression: the cross-worker tuning audit feed redacts stored entries on read.

``GET /dashboard/cross-worker-tuning/audit`` serves rows of the same
``admin_audit_log`` table as ``/admin/audit/logs``. The audit routes scrub every
served text field with ``redact_secrets`` so a secret in a historically-unredacted
row never reaches an admin, but this feed returned ``details`` / ``ip_address``
(and the joined username) verbatim. Pin the read-time scrubbing on both the
dict-row and tuple-row branches of the handler.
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
from src.api.routes.admin import dashboard

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
_RAW_DETAILS = f"reason=spam password={_SECRET}"
_RAW_IP = f"token={_SECRET}"
_RAW_USERNAME = f"admin session={_SECRET}"
_TIMESTAMP = 1700000000000


def _req() -> Request:
    return cast(Request, SimpleNamespace())


class _DB:
    """Minimal DB adapter returning one pre-populated audit row."""

    def __init__(self, row):
        self._row = row

    def fetch_all(self, query, params=None):
        return [self._row]


def _call(monkeypatch, row):
    monkeypatch.setattr(dashboard, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(dashboard, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(api, "get_db", lambda: _DB(row))
    return asyncio.run(dashboard.get_cross_worker_tuning_audit(_req(), limit=20))


_DICT_ROW = {
    "id": 1,
    "admin_id": 2,
    "username": _RAW_USERNAME,
    "details": _RAW_DETAILS,
    "ip_address": _RAW_IP,
    "status": "success",
    "created_at": _TIMESTAMP,
}
_TUPLE_ROW = (
    1,
    2,
    _RAW_USERNAME,
    _RAW_DETAILS,
    _RAW_IP,
    "success",
    _TIMESTAMP,
)


@pytest.mark.parametrize("row", [_DICT_ROW, _TUPLE_ROW], ids=["dict-row", "tuple-row"])
def test_tuning_audit_redacts_stored_secrets_at_read_time(monkeypatch, row):
    # Non-vacuity: the fixture row really carries the secret in the exact
    # fields the endpoint serves, so an unredacted response would leak it.
    assert _SECRET in _RAW_DETAILS
    assert _SECRET in _RAW_IP
    assert _SECRET in _RAW_USERNAME

    result = _call(monkeypatch, row)

    entries = result["entries"]
    assert len(entries) == 1  # the feed really returned the row (not vacuous)
    serialized = json.dumps(entries)
    assert _SECRET not in serialized, serialized
    # The entry keeps its non-secret shape and values.
    assert entries[0]["id"] == 1
    assert entries[0]["admin_id"] == "2"
    assert entries[0]["status"] == "success"
    assert entries[0]["created_at"] == _TIMESTAMP


def test_tuning_audit_handler_invokes_redaction():
    """Structural ratchet: a future writer must keep the read-time scrub."""
    source = inspect.getsource(dashboard.get_cross_worker_tuning_audit)
    assert "redact_secrets" in source
