"""Admin ban/unban must re-assert hierarchy at the write, not just before it.

``_ensure_can_target_admin`` samples the target's role position once and the
ban/unban write then runs in a separate autocommitted statement. A target
promoted (or actor demoted) in that window used to be banned/unbanned by an
actor who no longer outranked it. These tests land the promotion exactly in
the gate->write gap against a real in-memory SQLite DB.
"""

from __future__ import annotations

import asyncio
import sqlite3
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import HTTPException, Request

import src.api as api
import src.core.admin as admin_core
from src.api.routes.admin import moderation

pytestmark = [pytest.mark.security, pytest.mark.unit]

ACTOR_ID = 1
TARGET_ID = 2

SCHEMA = """
CREATE TABLE auth_users (id INTEGER PRIMARY KEY, username TEXT);
CREATE TABLE admin_users (id INTEGER PRIMARY KEY, username TEXT);
CREATE TABLE admin_roles (
  id INTEGER PRIMARY KEY, name TEXT, position INTEGER,
  is_system INTEGER DEFAULT 0
);
CREATE TABLE admin_role_assignments (admin_id INTEGER, role_id INTEGER);
CREATE TABLE media_blocked_users (
  user_id INTEGER, reason TEXT, blocked_at INTEGER,
  blocked_by INTEGER, expires_at INTEGER
);
"""


class _RaceDB:
    """SQLite double that promotes the target at the gate->write cut."""

    def __init__(self, *, promote: bool = True, pre_blocked: bool = False):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.execute(
            "INSERT INTO auth_users (id, username) VALUES (1, 'actor'), (2, 'target')"
        )
        self.conn.execute(
            "INSERT INTO admin_users (id, username) VALUES (1, 'actor'), (2, 'target')"
        )
        self.conn.execute(
            "INSERT INTO admin_roles (id, name, position, is_system) VALUES "
            "(10, 'actor-role', 100, 0), (20, 'target-role', 50, 0), "
            "(30, 'promoted-role', 150, 0)"
        )
        self.conn.execute(
            "INSERT INTO admin_role_assignments (admin_id, role_id) "
            "VALUES (1, 10), (2, 20)"
        )
        if pre_blocked:
            self.conn.execute(
                "INSERT INTO media_blocked_users "
                "(user_id, reason, blocked_at, blocked_by, expires_at) "
                "VALUES (2, 'prior', 0, 1, NULL)"
            )
        self.conn.commit()
        self.promote = promote
        self.race_landed = False
        self.executed = []

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params or ()).fetchone()
        result = {k: row[k] for k in row.keys()} if row is not None else None
        norm = " ".join(sql.split())
        if (
            self.promote
            and not self.race_landed
            and "MAX(r.position)" in norm
            and params
            and int(params[0]) == TARGET_ID
        ):
            self.conn.execute(
                "DELETE FROM admin_role_assignments WHERE admin_id = ?", (TARGET_ID,)
            )
            self.conn.execute(
                "INSERT INTO admin_role_assignments (admin_id, role_id) VALUES (?, 30)",
                (TARGET_ID,),
            )
            self.conn.commit()
            self.race_landed = True
        return result

    def execute(self, sql, params=()):
        norm = " ".join(sql.split())
        self.executed.append((norm, tuple(params or ())))
        return self.conn.execute(sql, params or ())

    def is_blocked(self, user_id: int) -> bool:
        return (
            self.conn.execute(
                "SELECT 1 FROM media_blocked_users WHERE user_id = ?", (user_id,)
            ).fetchone()
            is not None
        )


def _req():
    return cast(Request, SimpleNamespace(client=SimpleNamespace(host="127.0.0.1")))


def _body(user_id="2"):
    return SimpleNamespace(user_id=user_id, reason="r", duration_hours=None)


def _patch(monkeypatch, db):
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, p: ACTOR_ID)
    monkeypatch.setattr(api, "get_db", lambda: db)

    def _block(target, reason, actor, duration):
        db.conn.execute(
            "INSERT INTO media_blocked_users "
            "(user_id, reason, blocked_at, blocked_by, expires_at) "
            "VALUES (?, ?, ?, ?, NULL)",
            (target, reason, 0, actor),
        )
        db.conn.commit()
        return True

    def _unblock(target):
        cur = db.conn.execute(
            "DELETE FROM media_blocked_users WHERE user_id = ?", (target,)
        )
        db.conn.commit()
        return cur.rowcount > 0

    monkeypatch.setattr(admin_core, "block_user", _block)
    monkeypatch.setattr(admin_core, "unblock_user", _unblock)


def test_ban_promoted_target_refused_at_write(monkeypatch):
    db = _RaceDB(promote=True)
    _patch(monkeypatch, db)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(moderation.block_user(_body(), _req()))

    assert db.race_landed is True, "race must land for a non-vacuous test"
    assert exc.value.status_code == 409
    assert db.is_blocked(TARGET_ID) is False, "stale grant reached the ban write"


def test_ban_no_race_still_succeeds(monkeypatch):
    db = _RaceDB(promote=False)
    _patch(monkeypatch, db)

    result = asyncio.run(moderation.block_user(_body(), _req()))

    assert result.success is True
    assert db.is_blocked(TARGET_ID) is True


def test_unban_promoted_target_refused_at_write(monkeypatch):
    db = _RaceDB(promote=True, pre_blocked=True)
    _patch(monkeypatch, db)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(moderation.unblock_user(TARGET_ID, _req()))

    assert db.race_landed is True
    assert exc.value.status_code == 409
    assert db.is_blocked(TARGET_ID) is True, "stale grant lifted the ban"


def test_write_guard_rechecks_positions_in_sql(monkeypatch):
    db = _RaceDB(promote=False)
    _patch(monkeypatch, db)
    asyncio.run(moderation.block_user(_body(), _req()))
    guard = [
        sql
        for sql, _ in db.executed
        if sql.startswith("UPDATE admin_users SET id = id")
    ]
    assert guard, "no write-time hierarchy CAS was issued"
    assert "MAX(r.position)" in guard[0]
