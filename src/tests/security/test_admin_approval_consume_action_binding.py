"""An approved ticket must not be consumed after its action binding changes.

SEC-1r2 moved the expiry re-check into the atomic consume and SEC-15r4
pinned that consume to ``(target_id, requested_by)``. Both left the ACTION
unbound on the write: the candidate SELECT filters on ``action_type``, but
the authoritative ``UPDATE ... WHERE id = ?`` never re-stated it. Every
other SELECT predicate is repeated on the write precisely so a row mutated
between selection and consumption cannot authorize an action it was never
granted for. A row re-pointed from action A to action B in that window was
still consumed -- a ticket approved for A spent on B.

The regression drives the real gate through a DB stub that mutates the row's
action_type after the SELECT and before the consume.
"""

import time

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.admin import utils as admin_utils
from src.core.admin import read_cache

pytestmark = [pytest.mark.security, pytest.mark.unit]

_FUTURE = int(time.time() * 1000) + 10_000_000


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _ApprovalDB:
    """Model the gate's two SQL statements; optionally mutate the row between them."""

    def __init__(self, rows, mutate_action=None):
        self.rows = rows
        self.mutate_action = mutate_action
        self.consume = None

    def fetch_one(self, sql, params=()):
        return {"admin_count": 2, "approval_id": self.rows[0]["id"]}

    def execute(self, sql, params=()):
        sql_norm = " ".join(str(sql).lower().split())
        assert "update admin_approvals" in sql_norm
        self.consume = (sql_norm, tuple(params))
        if self.mutate_action is not None:
            self.rows[0]["action_type"] = self.mutate_action
        row = self.rows[0]
        action_params = [p for p in params if isinstance(p, str)]
        has_action_guard = "action_type = ?" in sql_norm
        if (
            has_action_guard
            and action_params
            and action_params[0] != row["action_type"]
        ):
            return _Cursor(0)
        row["status"] = "consumed"
        return _Cursor(1)


def _call_gate(monkeypatch, db, action):
    monkeypatch.setattr(api, "get_db", lambda: db)
    monkeypatch.setattr(
        admin_utils.config,
        "get",
        lambda key, default=None: (
            {"approval_workflows": {"single_admin_bypass": False}}
            if key == "admin_ui"
            else default
        ),
    )
    monkeypatch.setattr(read_cache, "invalidate_approval_caches", lambda: None)
    try:
        return admin_utils.require_approved_request(action), None
    except HTTPException as exc:
        return None, exc


def _row(**overrides):
    row = {
        "id": 7001,
        "status": "approved",
        "expires_at": _FUTURE,
        "action_type": "migrations.run",
    }
    row.update(overrides)
    return row


def test_approval_for_action_a_cannot_be_spent_after_row_switches_to_b(monkeypatch):
    row = _row()
    db = _ApprovalDB([row], mutate_action="migrations.rollback")
    approval_id, exc = _call_gate(monkeypatch, db, "migrations.run")
    assert approval_id is None and isinstance(exc, HTTPException), (
        "the gate must refuse when the row no longer matches the requested action",
        db.consume,
    )
    assert exc.status_code == 403
    assert row["status"] == "approved", "the wrong-action ticket was consumed"


def test_consume_restates_action_binding_and_legitimate_action_still_consumes(monkeypatch):
    row = _row()
    db = _ApprovalDB([row])
    approval_id, exc = _call_gate(monkeypatch, db, "migrations.run")
    assert exc is None and approval_id == 7001
    assert row["status"] == "consumed"
    sql, params = db.consume
    assert "action_type = ?" in sql, sql
    assert "migrations.run" in params, params
