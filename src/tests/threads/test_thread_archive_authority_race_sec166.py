"""SEC-166: archiving a thread must re-assert its authority predicate at write.

``archive_thread`` decides that the caller may manage a thread from one read
snapshot: ``can_manage_thread`` grants either thread ownership or a
server-scoped role-derived ``threads.manage`` grant. The decision is a read
snapshot; the state-changing UPDATE that follows is a separate, autocommitted
statement whose WHERE only re-checks ``state``. A moderator demoted (or a
thread ownership transferred) in that gate->write window used to keep
archiving a thread they no longer had authority over on the stale grant.

The guard now re-asserts the full predicate inside a no-op UPDATE's WHERE:
ownership is recomputed from the row being written and the role grant from the
authoritative server/member/role tables as the write executes. A lost race
matches zero rows, so the fail-closed rowcount check denies before any state
change. The regression injects the demotion deterministically inside the gate
(no sleeps) and proves the guarded UPDATE matches zero rows on a real
in-memory SQLite database.
"""

import sqlite3
from types import SimpleNamespace

import pytest

from src.core.threads.exceptions import PermissionDeniedError
from src.core.threads.manager import statemgmt as statemgmt_module
from src.core.threads.manager.statemgmt import ThreadStateMixin

pytestmark = [pytest.mark.unit, pytest.mark.security]

THREAD_ID = 42
SERVER_ID = 7
THREAD_OWNER = 11
MOD_ID = 22
MANAGE_ROLE_ID = 90

SCHEMA = """
CREATE TABLE thread_threads (
  id INTEGER PRIMARY KEY, channel_id INTEGER, server_id INTEGER,
  owner_id INTEGER, state TEXT, archived_at INTEGER, last_message_at INTEGER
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
CREATE TABLE srv_channel_overrides (
  id INTEGER PRIMARY KEY, channel_id INTEGER, target_type TEXT,
  target_id INTEGER, allow TEXT, deny TEXT
);
"""


class _DB:
    """Minimal DB double over a real in-memory SQLite connection."""

    def __init__(
        self, thread_owner=THREAD_OWNER, grant_role=True, server_owner=THREAD_OWNER
    ):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.execute(
            "INSERT INTO srv_servers (id, owner_id, deleted) VALUES (?, ?, 0)",
            (SERVER_ID, server_owner),
        )
        self.conn.execute(
            "INSERT INTO srv_members (id, server_id, user_id) VALUES (?, ?, ?)",
            (1, SERVER_ID, MOD_ID),
        )
        self.conn.execute(
            "INSERT INTO srv_roles (id, server_id, permissions, deleted) "
            "VALUES (?, ?, ?, 0)",
            (MANAGE_ROLE_ID, SERVER_ID, '{"threads.manage": true}'),
        )
        if grant_role:
            self.conn.execute(
                "INSERT INTO srv_member_roles (id, member_id, role_id) "
                "VALUES (1, 1, ?)",
                (MANAGE_ROLE_ID,),
            )
        self.conn.execute(
            "INSERT INTO thread_threads "
            "(id, channel_id, server_id, owner_id, state) "
            "VALUES (?, 5, ?, ?, 'active')",
            (THREAD_ID, SERVER_ID, thread_owner),
        )
        self.executed = []

    def execute(self, sql, params=(), **kwargs):
        normalized = " ".join(sql.split())
        self.executed.append((normalized, tuple(params or ())))
        return self.conn.execute(sql, params or ())

    def state(self):
        return self.conn.execute(
            "SELECT state FROM thread_threads WHERE id = ?", (THREAD_ID,)
        ).fetchone()[0]

    def has_manage_role(self, user_id):
        return (
            self.conn.execute(
                "SELECT 1 FROM srv_members m "
                "JOIN srv_member_roles mr ON mr.member_id = m.id "
                "JOIN srv_roles r ON r.id = mr.role_id "
                "WHERE m.user_id = ? AND r.server_id = ? AND r.deleted = 0 "
                "AND (r.permissions LIKE '%\"threads.manage\":true%' "
                "OR r.permissions LIKE '%\"threads.manage\": true%')",
                (user_id, SERVER_ID),
            ).fetchone()
            is not None
        )

    def revoke_manage_role(self, user_id):
        self.conn.execute(
            "DELETE FROM srv_member_roles WHERE role_id = ? AND member_id "
            "IN (SELECT id FROM srv_members WHERE user_id = ?)",
            (MANAGE_ROLE_ID, user_id),
        )

    def transfer_ownership(self, new_owner):
        self.conn.execute(
            "UPDATE thread_threads SET owner_id = ? WHERE id = ?",
            (new_owner, THREAD_ID),
        )


def _manager(db, monkeypatch, *, demote_in_gate=False, transfer_in_gate=False):
    mgr = object.__new__(ThreadStateMixin)
    mgr._db = db
    mgr._encrypt_thread_names = False
    calls = {"gate": 0}

    def _gate(user_id, thread_id):
        calls["gate"] += 1
        granted = db.has_manage_role(user_id) or (
            user_id == THREAD_OWNER
            and db.conn.execute(
                "SELECT owner_id FROM thread_threads WHERE id = ?", (thread_id,)
            ).fetchone()[0]
            == THREAD_OWNER
        )
        if demote_in_gate and granted:
            db.revoke_manage_role(user_id)
        if transfer_in_gate and granted:
            db.transfer_ownership(99999)
        return granted

    monkeypatch.setattr(mgr, "can_manage_thread", _gate)
    monkeypatch.setattr(mgr, "_get_timestamp", lambda: 12345)
    monkeypatch.setattr(
        mgr,
        "get_thread",
        lambda user_id, thread_id: SimpleNamespace(state=db.state()),
    )
    # The read snapshot is supplied deterministically; the race is injected
    # inside the gate, not through wall-clock timing.
    monkeypatch.setattr(
        statemgmt_module,
        "_get_thread_internal",
        lambda db_, thread_id, encrypt: SimpleNamespace(state=db.state()),
    )
    return mgr, calls


def _guard_statements(db):
    return [
        sql
        for sql, _ in db.executed
        if sql.startswith("UPDATE thread_threads SET id = id")
    ]


def test_demoted_moderator_cannot_archive_on_stale_grant(monkeypatch):
    db = _DB()
    mgr, calls = _manager(db, monkeypatch, demote_in_gate=True)

    with pytest.raises(PermissionDeniedError):
        mgr.archive_thread(MOD_ID, THREAD_ID)

    # Non-vacuous: the gate really authorized on a grant revoked afterwards.
    assert calls["gate"] == 1
    assert db.has_manage_role(MOD_ID) is False
    assert db.state() == "active", "stale grant archived another owner's thread"
    # The write re-asserted both halves of the authority predicate in SQL.
    guards = _guard_statements(db)
    assert len(guards) == 1
    assert "owner_id = ?" in guards[0]
    assert "srv_member_roles" in guards[0]
    assert "srv_roles" in guards[0]
    assert "threads.manage" in guards[0]
    # No status-changing UPDATE ran after the lost race.
    assert not any(
        sql.startswith("UPDATE thread_threads SET state")
        for sql, _ in db.executed
    )


def test_live_moderator_can_still_archive(monkeypatch):
    db = _DB()
    mgr, _ = _manager(db, monkeypatch, demote_in_gate=False)

    archived = mgr.archive_thread(MOD_ID, THREAD_ID)

    assert archived.state == "archived"
    assert db.state() == "archived"
    assert len(_guard_statements(db)) == 1


def test_owner_can_archive_without_role_grant(monkeypatch):
    db = _DB(thread_owner=THREAD_OWNER, grant_role=False)
    mgr, _ = _manager(db, monkeypatch)

    archived = mgr.archive_thread(THREAD_OWNER, THREAD_ID)

    assert archived.state == "archived"
    assert db.state() == "archived"
    guards = _guard_statements(db)
    assert len(guards) == 1
    assert "owner_id = ?" in guards[0]


def test_ownership_transfer_in_gate_denies(monkeypatch):
    # A separate server owner keeps the server-owner grant from masking the
    # thread-ownership loss being exercised here.
    db = _DB(server_owner=777)
    mgr, _ = _manager(db, monkeypatch, transfer_in_gate=True)

    with pytest.raises(PermissionDeniedError):
        mgr.archive_thread(THREAD_OWNER, THREAD_ID)

    assert db.state() == "active"
