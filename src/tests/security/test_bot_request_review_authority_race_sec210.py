"""SEC-210: bot-request review must re-assert its authority at write time.

The review gate samples two things from one read snapshot: ownership
(``requester_id != reviewer_id``) and the reviewer's server-scoped
``server.manage`` grant. The state-changing UPDATE is a separate,
autocommitted statement. Without a write-time re-assertion a reviewer demoted
(or a request reassigned to the reviewer) in the gate->write window still
approves the bot and auto-installs it on the stale grant.

The regression injects the demotion/reassignment deterministically inside the
gate (no sleeps or wall-clock timing) and proves the guarded UPDATE matches
zero rows on a real in-memory SQLite database: the request stays pending and
no auto-approval side effect runs.
"""

import json
import sqlite3
from unittest.mock import patch

import pytest

from src.core.applications.exceptions import PermissionDeniedError
from src.core.applications.manager.bot_management import BotManagementMixin

pytestmark = [pytest.mark.unit, pytest.mark.security]

REQUEST_ID = 42
SERVER_ID = 7
REQUESTER_ID = 11
REVIEWER_ID = 22
MANAGE_ROLE_ID = 90

SCHEMA = """
CREATE TABLE app_bot_requests (
  id INTEGER PRIMARY KEY, server_id INTEGER, application_id INTEGER,
  requester_id INTEGER, reason TEXT, status TEXT, reviewed_by INTEGER,
  review_reason TEXT, created_at INTEGER, updated_at INTEGER
);
CREATE TABLE srv_servers (id INTEGER PRIMARY KEY, owner_id INTEGER, deleted INTEGER DEFAULT 0);
CREATE TABLE srv_members (id INTEGER PRIMARY KEY, server_id INTEGER, user_id INTEGER);
CREATE TABLE srv_roles (
  id INTEGER PRIMARY KEY, server_id INTEGER, permissions TEXT,
  deleted INTEGER DEFAULT 0, position INTEGER DEFAULT 0
);
CREATE TABLE srv_member_roles (
  id INTEGER PRIMARY KEY, member_id INTEGER, role_id INTEGER
);
"""


class _Cursor:
    def __init__(self, cursor):
        self._cursor = cursor
        self.rowcount = cursor.rowcount

    def fetchone(self):
        return self._cursor.fetchone()


class _DB:
    """Minimal DB double over a real in-memory SQLite connection."""

    def __init__(self, requester=REQUESTER_ID):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.execute(
            "INSERT INTO srv_servers (id, owner_id, deleted) VALUES (?, ?, 0)",
            (SERVER_ID, 999),
        )
        self.conn.execute(
            "INSERT INTO srv_members (id, server_id, user_id) VALUES (1, ?, ?)",
            (SERVER_ID, REVIEWER_ID),
        )
        self.conn.execute(
            "INSERT INTO srv_roles (id, server_id, permissions, deleted) "
            "VALUES (?, ?, ?, 0)",
            (MANAGE_ROLE_ID, SERVER_ID, json.dumps({"server.manage": True})),
        )
        self.conn.execute(
            "INSERT INTO srv_member_roles (id, member_id, role_id) VALUES (1, 1, ?)",
            (MANAGE_ROLE_ID,),
        )
        self.conn.execute(
            "INSERT INTO app_bot_requests "
            "(id, server_id, application_id, requester_id, reason, status, "
            "created_at, updated_at) "
            "VALUES (?, ?, 5, ?, 'review me', 'pending', 1, 1)",
            (REQUEST_ID, SERVER_ID, requester),
        )
        self.executed = []

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params or ()).fetchone()
        return {k: row[k] for k in row.keys()} if row is not None else None

    def execute(self, sql, params=()):
        self.executed.append((" ".join(sql.split()), tuple(params or ())))
        return _Cursor(self.conn.execute(sql, params or ()))

    def state(self):
        row = self.conn.execute(
            "SELECT status, reviewed_by FROM app_bot_requests WHERE id = ?",
            (REQUEST_ID,),
        ).fetchone()
        return row["status"], row["reviewed_by"]

    def demote_reviewer(self):
        self.conn.execute(
            "DELETE FROM srv_member_roles WHERE role_id = ?", (MANAGE_ROLE_ID,)
        )

    def reassign_request(self, new_requester):
        self.conn.execute(
            "UPDATE app_bot_requests SET requester_id = ? WHERE id = ?",
            (new_requester, REQUEST_ID),
        )


class _Servers:
    """Authoritative grant resolver that injects the race inside the gate."""

    def __init__(self, db, *, demote=False, reassign=False):
        self.db = db
        self.demote = demote
        self.reassign = reassign
        self.calls = 0

    def has_permission(self, user_id, server_id, permission):
        self.calls += 1
        granted = (
            self.db.conn.execute(
                "SELECT 1 FROM srv_members m "
                "JOIN srv_member_roles mr ON mr.member_id = m.id "
                "JOIN srv_roles r ON r.id = mr.role_id "
                "WHERE m.user_id = ? AND m.server_id = ? AND r.deleted = 0 "
                "AND r.permissions LIKE '%\"server.manage\": true%'",
                (user_id, server_id),
            ).fetchone()
            is not None
        )
        if granted and self.demote:
            self.db.demote_reviewer()
        if granted and self.reassign:
            self.db.reassign_request(REVIEWER_ID)
        return granted


def _manager(db, servers):
    mgr = object.__new__(BotManagementMixin)
    mgr._db = db
    mgr._servers = servers
    mgr._get_timestamp = lambda: 12345
    return mgr


def test_review_rejects_demoted_reviewer_at_write():
    db = _DB()
    mgr = _manager(db, _Servers(db, demote=True))
    with patch.object(mgr, "approve_bot") as approve:
        with pytest.raises(PermissionDeniedError, match="changed concurrently"):
            mgr.review_bot_request(SERVER_ID, REQUEST_ID, REVIEWER_ID, True)
    assert db.state() == ("pending", None)
    approve.assert_not_called()


def test_review_rejects_ownership_change_at_write():
    db = _DB()
    mgr = _manager(db, _Servers(db, reassign=True))
    with patch.object(mgr, "approve_bot") as approve:
        with pytest.raises(PermissionDeniedError, match="changed concurrently"):
            mgr.review_bot_request(SERVER_ID, REQUEST_ID, REVIEWER_ID, True)
    assert db.state() == ("pending", None)
    approve.assert_not_called()


def test_review_succeeds_when_authority_still_holds():
    db = _DB()
    mgr = _manager(db, _Servers(db))
    with patch.object(mgr, "approve_bot") as approve:
        result = mgr.review_bot_request(SERVER_ID, REQUEST_ID, REVIEWER_ID, True)
    assert result.status.value == "approved"
    assert db.state() == ("approved", REVIEWER_ID)
    approve.assert_called_once()
