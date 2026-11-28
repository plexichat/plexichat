"""cancel_approval must re-assert its authority predicate at the write.

The cancel gate decides that the caller may cancel when they are either the
requester (ownership) or a super admin (the ``*`` scope, resolved from the
actor's assigned roles). That decision is a read snapshot; the cancel then
writes in a separate, autocommitted statement. A super admin demoted in the
gate->write window used to keep cancelling other admins' approvals on the
stale grant, because the write's WHERE only re-checked ``status = 'pending'``.

The regression injects the demotion deterministically inside the gate (no
sleeps or wall-clock timing) and proves the guarded UPDATE matches zero rows:
the approval stays pending and no audit/cache/alert side effect runs. An
in-memory SQLite database backs the whole test.
"""

import asyncio
import json
import sqlite3
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.admin import approvals as approvals_routes
from src.core.admin import permissions as perm_core

pytestmark = [pytest.mark.unit, pytest.mark.security]

APPROVAL_ID = 42
ACTOR_ID = 1
REQUESTER_ID = 2
SUPER_ROLE = 10

SCHEMA = """
CREATE TABLE admin_users (id INTEGER PRIMARY KEY, username TEXT);
CREATE TABLE admin_roles (
  id INTEGER PRIMARY KEY, name TEXT, permissions TEXT,
  is_system INTEGER DEFAULT 0, position INTEGER DEFAULT 0
);
CREATE TABLE admin_role_assignments (
  admin_id INTEGER NOT NULL, role_id INTEGER NOT NULL,
  PRIMARY KEY (admin_id, role_id)
);
CREATE TABLE admin_approvals (
  id INTEGER PRIMARY KEY, action_type TEXT, requested_by INTEGER,
  status TEXT, expires_at INTEGER, updated_at INTEGER
);
"""


class _Cursor:
    def __init__(self, conn):
        self._cursor = conn
        self.rowcount = conn.rowcount

    def fetchone(self):
        return self._cursor.fetchone()


class _DB:
    """Minimal DB double over a real in-memory SQLite connection."""

    def __init__(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.execute(
            "INSERT INTO admin_users (id, username) VALUES (?, ?), (?, ?)",
            (ACTOR_ID, "actor", REQUESTER_ID, "requester"),
        )
        self.conn.execute(
            "INSERT INTO admin_roles (id, name, permissions, position) "
            "VALUES (?, ?, ?, 100)",
            (SUPER_ROLE, "super_admin", json.dumps({"*": True})),
        )
        self.conn.execute(
            "INSERT INTO admin_role_assignments (admin_id, role_id) VALUES (?, ?)",
            (ACTOR_ID, SUPER_ROLE),
        )
        self.conn.execute(
            "INSERT INTO admin_approvals "
            "(id, action_type, requested_by, status, expires_at, updated_at) "
            "VALUES (?, ?, ?, 'pending', ?, 0)",
            (APPROVAL_ID, "users.force_purge", REQUESTER_ID, 9_999_999_999_999),
        )
        self.executed = []

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params or ()).fetchone()
        if row is None:
            return None
        return {key: row[key] for key in row.keys()}

    def execute(self, sql, params=()):
        self.executed.append((" ".join(sql.split()), tuple(params or ())))
        cursor = self.conn.execute(sql, params or ())
        return _Cursor(cursor)

    def status(self):
        return self.conn.execute(
            "SELECT status FROM admin_approvals WHERE id = ?", (APPROVAL_ID,)
        ).fetchone()[0]

    def is_super(self, admin_id):
        return (
            self.conn.execute(
                "SELECT 1 FROM admin_role_assignments "
                "WHERE admin_id = ? AND role_id = ?",
                (admin_id, SUPER_ROLE),
            ).fetchone()
            is not None
        )

    def demote(self, admin_id):
        self.conn.execute(
            "DELETE FROM admin_role_assignments "
            "WHERE admin_id = ? AND role_id = ?",
            (admin_id, SUPER_ROLE),
        )


def _request():
    return SimpleNamespace(client=None)


def _run_cancel(db, monkeypatch, demote_in_gate, actor_id=ACTOR_ID):
    calls = {"audit": 0, "cache": 0, "gate": 0}

    def _gate(admin_id, required, _db, *_a, **_kw):
        calls["gate"] += 1
        # The gate sees the live super-admin grant and authorizes the actor.
        granted = db.is_super(admin_id)
        if demote_in_gate and granted:
            # Race lands strictly between the authorization read and the
            # cancel write: the actor loses the super-admin role here.
            db.demote(admin_id)
        return SimpleNamespace(has_permission=granted)

    monkeypatch.setattr(approvals_routes, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        approvals_routes, "require_admin_permission", lambda request, scope: actor_id
    )
    monkeypatch.setattr(api, "get_db", lambda: db)
    monkeypatch.setattr(perm_core, "check_permission", _gate)
    monkeypatch.setattr(
        perm_core, "log_admin_action", lambda *a, **kw: calls.__setitem__("audit", 1)
    )
    monkeypatch.setattr(
        "src.core.admin.read_cache.invalidate_approval_caches",
        lambda: calls.__setitem__("cache", 1),
    )
    return calls


def test_demoted_super_admin_cannot_cancel_on_stale_grant(monkeypatch):
    db = _DB()
    calls = _run_cancel(db, monkeypatch, demote_in_gate=True)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(approvals_routes.cancel_approval(_request(), APPROVAL_ID))

    # Non-vacuous: the gate really authorized on a grant that was then revoked.
    assert calls["gate"] == 1
    assert db.is_super(ACTOR_ID) is False
    assert db.status() == "pending", "stale grant cancelled another admin's approval"
    assert exc.value.status_code == 409
    # No side effects after the lost race.
    assert calls["audit"] == 0
    assert calls["cache"] == 0
    # The write actually re-asserted the authority in its WHERE.
    cancels = [sql for sql, _ in db.executed if sql.startswith("UPDATE admin_approvals")]
    assert len(cancels) == 1
    assert "admin_role_assignments" in cancels[0]
    assert 'car.permissions LIKE' in cancels[0]


def test_live_super_admin_can_still_cancel(monkeypatch):
    db = _DB()
    calls = _run_cancel(db, monkeypatch, demote_in_gate=False)

    asyncio.run(approvals_routes.cancel_approval(_request(), APPROVAL_ID))

    assert db.is_super(ACTOR_ID) is True
    assert db.status() == "cancelled"
    assert calls["audit"] == 1
    assert calls["cache"] == 1


def test_requester_can_cancel_without_super_admin(monkeypatch):
    db = _DB()
    calls = _run_cancel(
        db, monkeypatch, demote_in_gate=False, actor_id=REQUESTER_ID
    )

    asyncio.run(approvals_routes.cancel_approval(_request(), APPROVAL_ID))

    assert db.status() == "cancelled"
    assert calls["audit"] == 1
