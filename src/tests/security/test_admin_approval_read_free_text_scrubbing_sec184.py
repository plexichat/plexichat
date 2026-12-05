"""SEC-184: admin approval read paths must normalise stored free text.

``request_approval`` already strips control characters from ``target_type``
before it reaches the single-line audit sink, but the approval list/detail and
comment read endpoints returned that same stored column (plus the other
free-text columns) verbatim. These canaries are non-vacuous: each fixture
genuinely carries ESC / line-separator characters before the read call and
asserts they are gone from every emitted branch afterwards.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

from src.api.routes.admin import approvals


pytestmark = pytest.mark.unit

CANARY = "SEC184_CANARY"
ESC = "\x1b"
SEP = "\u2028"
NEL = "\u0085"


def _poison(field: str) -> str:
    return f"ok-{field}-{ESC}[31m{SEP}{NEL}KEEPME"


def _clean(field: str) -> str:
    return f"ok-{field}-[31mKEEPME"


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _row_dict() -> dict:
    return {
        "id": 42,
        "requested_by": 7,
        "action_type": _poison("action_type"),
        "target_type": _poison("target_type"),
        "target_id": 99,
        "action_details": _poison("action_details"),
        "status": _poison("status"),
        "required_approvals": 2,
        "current_approvals": 0,
        "approved_by": "[]",
        "rejected_by": None,
        "rejection_reason": _poison("rejection_reason"),
        "expires_at": None,
        "created_at": 1,
        "updated_at": 2,
    }


def _row_tuple(row: dict) -> tuple:
    keys = (
        "id",
        "requested_by",
        "action_type",
        "target_type",
        "target_id",
        "action_details",
        "status",
        "required_approvals",
        "current_approvals",
        "approved_by",
        "rejected_by",
        "rejection_reason",
        "expires_at",
        "created_at",
        "updated_at",
    )
    return tuple(row[k] for k in keys)


class _DB:
    def __init__(self, rows):
        self._rows = rows

    def fetch_all(self, query, params=None):
        return list(self._rows)

    def fetch_one(self, query, params=None):
        return dict(self._rows[0]) if self._rows else None


def _gate(monkeypatch):
    monkeypatch.setattr(approvals, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(approvals, "require_admin_permission", lambda r, s: 7)


def _assert_clean(value, field: str) -> None:
    assert value == _clean(field), (field, repr(value))
    assert ESC not in value and SEP not in value and NEL not in value
    assert "KEEPME" in value


def test_serialize_approval_row_scrubs_both_row_shapes(monkeypatch):
    row = _row_dict()
    # Non-vacuous: the fixture is genuinely poisoned before the call.
    assert ESC in row["target_type"] and SEP in row["rejection_reason"]
    assert NEL in row["action_details"]

    dict_result = approvals._serialize_approval_row(row)
    tuple_result = approvals._serialize_approval_row(_row_tuple(row))
    for value in (dict_result, tuple_result):
        for field in (
            "action_type",
            "target_type",
            "action_details",
            "status",
            "rejection_reason",
        ):
            _assert_clean(value[field], field)
        assert value["id"] == "42" and value["requested_by"] == "7"
        assert value["target_id"] == "99" and value["rejected_by"] is None
    assert dict_result == tuple_result, "dict-row and tuple-row branches diverged"


def test_list_and_detail_read_endpoints_scrub_controls(monkeypatch):
    monkeypatch.setattr(
        "src.core.admin.read_cache.get_or_render",
        lambda namespace, params, render, ttl=None: render(),
    )
    row = _row_dict()
    assert ESC in row["target_type"]
    db = _DB([row])
    monkeypatch.setattr("src.api.get_db", lambda: db)
    _gate(monkeypatch)

    listed = asyncio.run(approvals.list_approvals(_req(), None, None, 10, 0))
    payload = json.loads(listed.body)["approvals"][0]
    detail = asyncio.run(approvals.get_approval(_req(), 42))
    for value in (payload, detail):
        for field in (
            "action_type",
            "target_type",
            "action_details",
            "status",
            "rejection_reason",
        ):
            _assert_clean(value[field], field)


def test_approval_comment_read_endpoint_scrubs_controls(monkeypatch):
    comment = _poison("comment")
    assert ESC in comment and SEP in comment
    monkeypatch.setattr(
        "src.api.get_db",
        lambda: _DB(
            [
                {
                    "id": 5,
                    "approval_id": 42,
                    "admin_id": 7,
                    "comment": comment,
                    "created_at": 3,
                }
            ]
        ),
    )
    _gate(monkeypatch)
    result = asyncio.run(approvals.get_approval_comments(_req(), 42, 10, 0))
    _assert_clean(result["comments"][0]["comment"], "comment")
    assert result["approval_id"] == "42"
