"""SEC-212: admin report detail reads must normalise the stored status label.

The admin report listing in ``admin/moderation.py`` normalises the free-text
``status``/``category`` columns with ``_safe_label`` before emitting them. The
report detail read used the same stored columns but returned ``status``
verbatim, so a C0/C1, line-separator or bidi character in a legacy row could
forge a line in a moderation log or split a downstream parser when a reviewer
opened the report. The canary below is genuinely poisoned before the call and
asserts the emitted value is clean for both the admin and reporter branches.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

from src.api.routes.features import reports as reports_route

pytestmark = pytest.mark.unit

ESC = "\x1b"
SEP = "\u2028"
NEL = "\u0085"
CANARY = f"pending-review{ESC}[31m{SEP}{NEL}KEEPME"
CLEAN = "pending-review[31mKEEPME"


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _row() -> dict:
    # A full reports-shaped dict row: the detail route maps dict rows directly.
    return {
        "id": 123,
        "reporter_id": 55,
        "reported_user_id": None,
        "report_type": "message",
        "reason": "spam api_key=legacy-secret",
        "category": "spam",
        "status": CANARY,
        "priority": 1,
        "details": None,
        "message_content": None,
        "created_at": 1,
    }


class _DB:
    def __init__(self, row: dict) -> None:
        self._row = row

    def fetch_one(self, query, params=None):
        if "FROM admin_users" in query:
            return {"id": 1}
        if "FROM reports" in query:
            return dict(self._row)
        return None


class _Token:
    user_id = 99
    token_type = "user"
    account_id = 99


def _wire(monkeypatch, *, is_admin: bool) -> None:
    monkeypatch.setattr(reports_route, "require_user_token", lambda u: None)
    monkeypatch.setattr(reports_route.api, "get_db", lambda: _DB(_ROW))
    monkeypatch.setattr(
        reports_route, "_is_genuine_reporter", lambda *a, **k: not is_admin
    )
    from src.core.admin import permissions

    monkeypatch.setattr(permissions, "check_admin_permission", lambda *a, **k: is_admin)


_ROW: dict = {}


def _details():
    return asyncio.run(
        reports_route.get_report_details(
            report_id=123, current_user=cast(object, _Token())
        )
    )


@pytest.mark.parametrize("is_admin", [True, False])
def test_report_detail_status_label_is_cleaned_on_read(monkeypatch, is_admin):
    global _ROW
    _ROW = _row()
    # Non-vacuity: the stored column is genuinely poisoned before the call.
    assert ESC in _ROW["status"] and SEP in _ROW["status"] and NEL in _ROW["status"]
    _wire(monkeypatch, is_admin=is_admin)

    response = _details()
    emitted = response["report"]["status"]
    assert emitted == CLEAN, (is_admin, repr(emitted))
    assert ESC not in emitted and SEP not in emitted and NEL not in emitted
    assert "KEEPME" in emitted
    # Neighbouring free-text fields keep their existing read-time redaction.
    assert "legacy-secret" not in response["report"]["reason"]


def test_report_detail_preserves_benign_status(monkeypatch):
    global _ROW
    _ROW = _row()
    _ROW["status"] = "resolved"
    _wire(monkeypatch, is_admin=True)
    assert _details()["report"]["status"] == "resolved"
