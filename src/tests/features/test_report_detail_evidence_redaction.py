"""Report detail must redact credentials pasted into evidence link columns.

``GET /features/reports/{id}`` scrubs the conventional free-text columns on
read, but the evidence columns (``reports.evidence_ids`` and
``message_reports.evidence_urls``) carry JSON-encoded URLs. The submission
gate rejects credentials in a URL authority, yet a token in a query string
passes validation and used to be returned verbatim to an authorized reviewer
(and to the reporter) through the detail endpoint. Pin read-time redaction
for those columns too.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any, cast

import pytest

import src.api as api
from src.api.routes.features.reports import get_report_details
from src.api.schemas.common import SnowflakeID
from src.core.admin.request_roles import clear_session_roles

pytestmark = pytest.mark.unit

REPORT_ID = 7
REPORTER_ID = "555"
ADMIN_ID = "900"
_SECRET = "s3cr3t-evidence-token"
_EVIDENCE = f"https://example.invalid/shot?api_key={_SECRET}"


def _viewer(user_id: str) -> Any:
    return SimpleNamespace(user_id=SnowflakeID(user_id), token_type="user")


class _EvidenceDB:
    """DB double exposing one report row with a leaky evidence column."""

    def __init__(self, *, column, value, admin_ids=(), role_permissions=None):
        self.column = column
        self.value = value
        self.admin_ids = {int(v) for v in admin_ids}
        self.role_permissions = role_permissions or {}

    def fetch_one(self, sql, params=()):
        if "FROM reports" in sql:
            row = {
                "id": REPORT_ID,
                "reporter_id": REPORTER_ID,
                "report_type": "message",
                "target_id": "42",
                "reason": "spam",
                "category": "other",
                "details": None,
                "message_content": None,
                "status": "open",
                "priority": "high",
            }
            row[self.column] = self.value
            return row
        if "FROM admin_users" in sql:
            uid = int(cast(Any, params)[0])
            return {"id": uid} if uid in self.admin_ids else None
        return None

    def fetch_all(self, sql, params=()):
        if "admin_roles" in sql and "admin_role_assignments" in sql:
            uid = int(cast(Any, params)[0])
            return [
                {
                    "id": idx + 1,
                    "name": f"role-{idx}",
                    "description": "",
                    "permissions": json.dumps(payload),
                    "created_at": 0,
                    "created_by": 0,
                    "is_system": 0,
                }
                for idx, payload in enumerate(self.role_permissions.get(uid, []))
            ]
        return []


@pytest.fixture(autouse=True)
def _wire_db(monkeypatch):
    clear_session_roles()
    holder: dict[str, _EvidenceDB] = {}
    monkeypatch.setattr(api, "get_db", lambda: holder["db"])
    return holder


def _call(holder, db, viewer_id):
    holder["db"] = db
    return asyncio.run(get_report_details(REPORT_ID, _viewer(viewer_id)))["report"]


def _admin_db(column, value):
    return _EvidenceDB(
        column=column,
        value=value,
        admin_ids=[ADMIN_ID],
        role_permissions={int(ADMIN_ID): [{"reports.read": True}]},
    )


@pytest.mark.parametrize("column", ["evidence_ids", "evidence_urls"])
def test_evidence_link_secrets_redacted_for_admin(_wire_db, column):
    value = json.dumps([_EVIDENCE])
    assert _SECRET in value  # non-vacuity: the fixture really carries the token
    report = _call(_wire_db, _admin_db(column, value), ADMIN_ID)
    serialized = json.dumps(report)
    assert _SECRET not in serialized, serialized
    assert "example.invalid" in serialized  # link shape survives the scrub


@pytest.mark.parametrize("column", ["evidence_ids", "evidence_urls"])
def test_evidence_link_secrets_redacted_for_reporter(_wire_db, column):
    value = json.dumps([_EVIDENCE])
    assert _SECRET in value
    report = _call(_wire_db, _EvidenceDB(column=column, value=value), REPORTER_ID)
    serialized = json.dumps(report)
    assert _SECRET not in serialized, serialized
    assert "example.invalid" in serialized
