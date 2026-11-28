"""An approved ticket must not be consumed after its action binding changes.

SEC-1r2 moved the expiry re-check into the atomic consume and SEC-15r4
pinned that consume to ``(target_id, requested_by)``. Both left the ACTION
unbound on the write: the candidate SELECT filters on ``action_type``, but
the authoritative ``UPDATE ... WHERE id = ?`` never re-stated it. Every
other SELECT predicate is repeated on the write precisely so a row mutated
between selection and consumption cannot authorize an action it was never
granted for. A row re-pointed from action A to action B in that window was
still consumed -- a ticket approved for A spent on B.

The single-use approval consume must re-check the action it was granted for.
``require_approved_request`` re-stated expiry, target and requester predicates
on the authoritative consume UPDATE, but the action type was only checked on
the preceding SELECT. A row whose ``action_type`` changed between selection and
consumption could therefore be spent authorizing a different privileged action
(action-swap TOCTOU). The consume must carry the requested action and refuse a
row that no longer matches it.

The regressions drive the real gate through DB stubs that mutate the row's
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
NOW = int(time.time() * 1000)
FUTURE = NOW + 10_000_000


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


# --- DEV (ours): action binding through the single-argument gate -------------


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


def test_consume_restates_action_binding_and_legitimate_action_still_consumes(
    monkeypatch,
):
    row = _row()
    db = _ApprovalDB([row])
    approval_id, exc = _call_gate(monkeypatch, db, "migrations.run")
    assert exc is None and approval_id == 7001
    assert row["status"] == "consumed"
    sql, params = db.consume
    assert "action_type = ?" in sql, sql
    assert "migrations.run" in params, params


# --- FIX (theirs): action-swap TOCTOU through the two-argument gate ----------


class _ActionSwapDB:
    """Approval selected as ``users.delete`` but changed to another action.

    ``fetch_one`` returns a matching approval id (the SELECT still saw the
    original action). Between that read and the consume the row's action is
    mutated -- standing in for a concurrent write or a stale replica. The
    authoritative UPDATE must re-check ``action_type`` and refuse the claim.
    """

    def __init__(self, action_at_consume="users.force_purge"):
        self.row = {
            "id": 7001,
            "requested_by": 200,
            "target_id": 111,
            "status": "approved",
            "expires_at": FUTURE,
            "updated_at": NOW,
            "action_at_consume": action_at_consume,
        }
        self.consume_sql = None
        self.consume_params = None

    def fetch_one(self, sql, params=()):
        p = tuple(params or ())
        assert p[0] == "users.delete"  # the SELECT is action-bound
        return {"admin_count": 3, "approval_id": self.row["id"]}

    def execute(self, sql, params=()):
        self.consume_sql = " ".join(str(sql).lower().split())
        self.consume_params = tuple(params or ())
        # The caller's action must be restated as a consume predicate. Pre-fix
        # there is no such bind parameter, so this guard is absent and the swap
        # goes through -- exactly the regression this test must catch.
        requested_action = (
            self.consume_params[7] if len(self.consume_params) > 7 else None
        )
        if (
            requested_action is not None
            and self.row["action_at_consume"] != requested_action
        ):
            return _Cursor(0)
        self.row["status"] = "consumed"
        return _Cursor(1)


def _wire(monkeypatch, db):
    monkeypatch.setattr("src.api.get_db", lambda: db)
    monkeypatch.setattr(
        admin_utils.config,
        "get",
        lambda key, default=None: (
            {"admin_ui": {"approval_workflows": {"single_admin_bypass": True}}}
            if key == "admin_ui"
            else default
        ),
    )
    monkeypatch.setattr(read_cache, "invalidate_approval_caches", lambda: None)


def test_action_swapped_after_select_cannot_be_consumed(monkeypatch):
    db = _ActionSwapDB(action_at_consume="users.force_purge")
    _wire(monkeypatch, db)
    with pytest.raises(HTTPException) as exc:
        admin_utils.require_approved_request("users.delete", (111, 200))
    assert exc.value.status_code == 403
    assert db.row["status"] == "approved"
    assert "action_type" in db.consume_sql
    assert db.consume_params is not None
    assert "users.delete" in db.consume_params


def test_matching_action_still_consumes_the_approval(monkeypatch):
    db = _ActionSwapDB(action_at_consume="users.delete")
    _wire(monkeypatch, db)
    assert admin_utils.require_approved_request("users.delete", (111, 200)) == 7001
    assert db.row["status"] == "consumed"
