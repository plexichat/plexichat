"""Report status reviews must emit an admin audit entry.

``PATCH /reports/{id}/status`` mutates moderation state (status, priority,
assignment, resolution) but used to leave no audit trail. This regression
asserts the shared sink is reached after a successful write with the acting
admin as actor and the report as target, while sensitive request fields are
not forwarded. It also proves the existing human-token/scope gate still
blocks writes without emitting an audit entry.
"""

from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.features import reports as reports_route
from src.api.routes.features.reports import (
    ReportStatusUpdateRequest,
    update_report_status,
)
from src.api.schemas.common import SnowflakeID
from src.core.admin.request_roles import clear_session_roles

pytestmark = pytest.mark.unit

REPORT_ID = 7
ADMIN_ID = "900"
SECRET_NOTES = "SECRET-admin-notes-should-never-be-audited"
SECRET_RESOLUTION = "SECRET-resolution-should-never-be-audited"


class _ScopeDB:
    """DB double: admin membership, role scopes and the reports gate."""

    def __init__(self, *, admin_ids=(), role_permissions=None):
        self.admin_ids = {int(value) for value in admin_ids}
        self.role_permissions = role_permissions or {}
        self.updates: list[str] = []

    def fetch_one(self, sql, params=()):
        if "AS is_admin" in sql and "AS report_exists" in sql:
            uid = int(cast(Any, params)[0])
            return {
                "is_admin": 1 if uid in self.admin_ids else None,
                "report_exists": 1,
            }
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

    def execute(self, sql, params=()):
        self.updates.append(sql)


class _Client:
    host = "203.0.113.9"


class _Request:
    client = _Client()


def _admin() -> Any:
    return SimpleNamespace(user_id=SnowflakeID(ADMIN_ID), token_type="user")


@pytest.fixture(autouse=True)
def _wire_db(monkeypatch):
    holder: dict[str, _ScopeDB] = {}
    monkeypatch.setattr(api, "get_db", lambda: holder["db"])
    # This suite isolates the audit sink and the human-token/scope gate. The
    # admin host perimeter is a separate in-handler guard; neutralise it here
    # so a direct handler call with a bare request reaches the code under test
    # (the same approach every other admin-route unit test uses).
    monkeypatch.setattr(
        reports_route, "check_host_restriction", lambda *args, **kwargs: None
    )
    clear_session_roles()
    return holder


def _call(db, body):
    return asyncio.run(update_report_status(REPORT_ID, body, _admin(), _Request()))


def test_status_change_emits_audit_with_actor_target_and_no_secrets(
    monkeypatch, _wire_db
):
    """A successful status write reaches the sink with actor/target only."""
    db = _ScopeDB(
        admin_ids=[ADMIN_ID],
        role_permissions={int(ADMIN_ID): [{"reports.action": True}]},
    )
    _wire_db["db"] = db

    seen: dict[str, Any] = {}

    def fake_sink(request, admin_id, action, target_type, target_id=None, details=None):
        seen.update(
            request=request,
            admin_id=admin_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details,
        )
        return True

    monkeypatch.setattr(reports_route, "log_admin_mutation", fake_sink)

    result = _call(
        db,
        ReportStatusUpdateRequest(
            status="resolved",
            admin_notes=SECRET_NOTES,
            resolution=SECRET_RESOLUTION,
        ),
    )

    assert result["status"] == "resolved"
    assert len(db.updates) == 1 and "UPDATE reports" in db.updates[0]
    assert seen, "the audit sink was never called for a successful status change"
    assert int(seen["admin_id"]) == int(ADMIN_ID)
    assert seen["action"] == "moderation.report.review"
    assert seen["target_type"] == "report"
    assert seen["target_id"] == REPORT_ID
    assert seen["request"].client.host == "203.0.113.9"
    # Non-vacuous redaction check: only the validated status is forwarded.
    assert seen["details"] == {"status": "resolved"}
    assert set(seen["details"]) == {"status"}
    blob = json.dumps({"details": seen["details"], "action": seen["action"]})
    assert SECRET_NOTES not in blob
    assert SECRET_RESOLUTION not in blob


def test_gate_denial_writes_nothing_and_emits_no_audit(monkeypatch, _wire_db):
    """The human-token/reports.action gate is unchanged and audited only on success."""
    db = _ScopeDB(admin_ids=[], role_permissions={})
    _wire_db["db"] = db
    seen: list[Any] = []
    monkeypatch.setattr(
        reports_route,
        "log_admin_mutation",
        lambda *args, **kwargs: seen.append(args),
    )

    with pytest.raises(HTTPException) as exc:
        _call(db, ReportStatusUpdateRequest(status="resolved"))

    assert exc.value.status_code == 403
    assert db.updates == []
    assert seen == []
