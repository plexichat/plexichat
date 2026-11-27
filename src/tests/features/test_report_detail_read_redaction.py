"""Report detail read path must redact stored free text on read.

``GET /features/reports/{id}`` (``get_report_details``) serves rows straight
from the ``reports`` / ``message_reports`` / ``user_reports`` tables. The admin
listing in ``moderation.py`` redacts every free-text column at read time so a
historically-unredacted row cannot leak a pasted credential to an authorized
reviewer. The detail route returned the same columns verbatim, so a token in a
reported message reached any admin with ``reports.read``. Pin read-time
``redact_secrets`` on that route for both the admin and reporter views.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from types import SimpleNamespace
from typing import Any, cast

import pytest

import src.api as api
from src.api.routes.features import reports as reports_mod
from src.api.routes.features.reports import get_report_details
from src.api.schemas.common import SnowflakeID
from src.core.admin.request_roles import clear_session_roles

pytestmark = pytest.mark.unit

REPORT_ID = 7
REPORTER_ID = "555"
ADMIN_ID = "900"

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is the shape redact_secrets' inline rule matches; it makes the
# fixture genuinely leaky rather than relying on a bare random string.
_CANARY = f"please review password={_SECRET}"
_TEXT_FIELDS = ("reason", "details", "message_content", "admin_notes", "resolution")


def _viewer(user_id: str) -> Any:
    return SimpleNamespace(user_id=SnowflakeID(user_id), token_type="user")


class _RedactionDB:
    """DB double returning one pre-populated (leaky) report row."""

    def __init__(self, *, admin_ids=(), role_permissions=None):
        self.admin_ids = {int(value) for value in admin_ids}
        self.role_permissions = role_permissions or {}
        self.row = {
            "id": REPORT_ID,
            "reporter_id": REPORTER_ID,
            "report_type": "message",
            "target_id": "42",
            "server_id": "999",
            "message_content": f"body api_key={_SECRET}",
            "reason": _CANARY,
            "category": "spam",
            "details": f"context token={_SECRET}",
            "status": "open",
            "priority": "high",
            "admin_notes": f"note secret={_SECRET}",
            "reviewed_by": None,
            "reviewed_at": None,
            "resolved_by": None,
            "resolved_at": None,
            "action_taken": None,
            "resolution": f"resolution password={_SECRET}",
            "escalated_at": None,
            "assigned_to": None,
            "updated_at": None,
        }

    def fetch_one(self, sql, params=()):
        if "FROM reports" in sql:
            return dict(self.row)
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
    holder: dict[str, _RedactionDB] = {}
    monkeypatch.setattr(api, "get_db", lambda: holder["db"])
    return holder


def _call(holder, db, viewer_id):
    holder["db"] = db
    return asyncio.run(get_report_details(REPORT_ID, _viewer(viewer_id)))


def _admin_db():
    return _RedactionDB(
        admin_ids=[ADMIN_ID],
        role_permissions={int(ADMIN_ID): [{"reports.read": True}]},
    )


def test_admin_detail_redacts_stored_secrets_at_read_time(_wire_db):
    db = _admin_db()
    # Non-vacuity: the fixture really carries the canary in every free-text
    # column the detail route serves.
    for field in _TEXT_FIELDS:
        assert _SECRET in db.row[field]

    result = _call(_wire_db, db, ADMIN_ID)["report"]
    serialized = json.dumps(result)
    assert _SECRET not in serialized, serialized
    # Non-secret shape/values survive the scrub.
    assert result["id"] == str(REPORT_ID)
    assert result["reporter_id"] == REPORTER_ID
    assert result["status"] == "open"
    assert result["admin_notes"]  # admin still sees the field, redacted
    assert "please review" in result["reason"]


def test_reporter_detail_redacts_stored_secrets_at_read_time(_wire_db):
    db = _RedactionDB()  # viewer is only the reporter, not an admin
    for field in ("reason", "details", "message_content"):
        assert _SECRET in db.row[field]

    result = _call(_wire_db, db, REPORTER_ID)["report"]
    serialized = json.dumps(result)
    assert _SECRET not in serialized, serialized
    # Reporter-facing admin fields remain stripped.
    assert "admin_notes" not in result
    assert "resolution" not in result
    assert "please review" in result["reason"]


def test_detail_handler_invokes_redaction():
    """Structural ratchet: a future writer must keep the read-time scrub."""
    handler = inspect.getsource(reports_mod.get_report_details)
    assert "redact_secrets" in handler
