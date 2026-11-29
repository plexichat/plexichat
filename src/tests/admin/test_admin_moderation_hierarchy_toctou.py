"""Ban/unban admin targets must re-assert hierarchy at the write, not just before it.

``POST/DELETE /admin/blocked-users`` sample the role-position hierarchy once in
``_ensure_can_target_admin`` and then issue the ban/unban write in a separate,
autocommitted statement. A target promoted (or an actor demoted) in that window
was still banned/unbanned by an actor who no longer outranked it -- the same
TOCTOU the other admin-targeting routes close with a write-time CAS.

These tests land the promotion exactly in the gate->write gap against a real
in-memory SQLite DB. Before the fix the stale grant still reached the ban write
and the tests failed; after the fix the CAS matches zero rows and refuses with
409. Strict-id and no-race controls pin the surrounding contract.
"""

import asyncio
import sqlite3
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import HTTPException, Request

import src.api as api
import src.core.admin as admin_core
from src.api.routes.admin import moderation
from src.api.routes.admin.users import admin_users

pytestmark = [pytest.mark.security, pytest.mark.unit]

ACTOR_ID = 1
TARGET_ID = 2

SCHEMA = """
CREATE TABLE auth_users (id INTEGER PRIMARY KEY, username TEXT);
CREATE TABLE admin_users (id INTEGER PRIMARY KEY, username TEXT);
CREATE TABLE admin_roles (id INTEGER PRIMARY KEY, name TEXT, position INTEGER);
CREATE TABLE admin_role_assignments (admin_id INTEGER, role_id INTEGER);
CREATE TABLE media_blocked_users (
  user_id INTEGER, reason TEXT, blocked_at INTEGER,
  blocked_by INTEGER, expires_at INTEGER
);
"""


class _RaceDB:
    """SQLite-backed double that double-promotes the target at the gate->write cut.

    The first hierarchy read (the route's pre-check) observes the target at
    position 50, below the actor's 100. Immediately after that read returns, the
    target is promoted to 150. The write-time CAS re-reads the positions and
    must therefore refuse the stale authorization.
    """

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
            "INSERT INTO admin_roles (id, name, position) "
            "VALUES (10, 'actor-role', 100), (20, 'target-role', 50), "
            "(30, 'promoted-role', 150)"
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
        result = {key: row[key] for key in row.keys()} if row is not None else None
        normalized = " ".join(sql.split())
        if (
            self.promote
            and not self.race_landed
            and "MAX(r.position)" in normalized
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
        normalized = " ".join(sql.split())
        self.executed.append((normalized, tuple(params or ())))
        return self.conn.execute(sql, params or ())

    def is_blocked(self, user_id: int) -> bool:
        return (
            self.conn.execute(
                "SELECT 1 FROM media_blocked_users WHERE user_id = ?", (user_id,)
            ).fetchone()
            is not None
        )


class _Core:
    """Records the ban/unban side effects so the test can prove they were skipped."""

    def __init__(self):
        self.db = None
        self.blocked = []
        self.unblocked = []

    def block_user(self, user_id, reason, admin_id, duration_hours=None):
        self.blocked.append(user_id)
        self.db.conn.execute(
            "INSERT OR REPLACE INTO media_blocked_users "
            "(user_id, reason, blocked_at, blocked_by, expires_at) "
            "VALUES (?, ?, 0, ?, NULL)",
            (user_id, reason, admin_id),
        )
        self.db.conn.commit()
        return True

    def unblock_user(self, user_id):
        self.unblocked.append(user_id)
        self.db.conn.execute(
            "DELETE FROM media_blocked_users WHERE user_id = ?", (user_id,)
        )
        self.db.conn.commit()
        return True


def _request() -> Request:
    return cast(Request, SimpleNamespace(client=None))


def _body(user_id="2", reason="spam"):
    # SimpleNamespace (not the Pydantic model) deliberately lets an uncanonical
    # id reach the route's own parse_id gate, as a direct caller could. The HTTP
    # schema serialises the id as a string, so mirror that on the success path.
    return SimpleNamespace(user_id=user_id, reason=reason, duration_hours=None)


def _patch(monkeypatch, db, core):
    core.db = db
    monkeypatch.setattr(moderation, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        moderation,
        "require_admin_permission",
        lambda request, perm: ACTOR_ID,
    )
    monkeypatch.setattr(api, "get_db", lambda: db)
    monkeypatch.setattr(admin_core, "block_user", core.block_user)
    monkeypatch.setattr(admin_core, "unblock_user", core.unblock_user)


def _guard_ran(db: _RaceDB) -> bool:
    return any(
        sql.startswith("UPDATE auth_users SET id = id") for sql, _ in db.executed
    )


class TestBlockUserHierarchyRace:
    def test_promoted_target_is_not_banned(self, monkeypatch):
        db = _RaceDB()
        core = _Core()
        _patch(monkeypatch, db, core)

        with pytest.raises(HTTPException) as exc:
            asyncio.run(moderation.block_user(_body(str(TARGET_ID)), _request()))

        # Non-vacuous: the promotion really landed and the CAS really ran.
        assert db.race_landed is True
        assert _guard_ran(db) is True
        assert exc.value.status_code == 409
        assert core.blocked == [], "a target above the actor must not be banned"
        assert db.is_blocked(TARGET_ID) is False

    def test_without_cas_guard_the_stale_ban_would_land(self, monkeypatch):
        """Pre-fix behaviour: disable every CAS and the same race bans a superior.

        This is the non-vacuity proof for the race test above -- the promotion
        is real and the only thing stopping the stale grant is a write-time
        CAS. ``block_user`` issues two of them: the module-local one folded
        into ``_ensure_can_target_admin`` and the one imported from
        ``admin_users`` at the write. Stub both; a single stub would leave the
        second guard to refuse with 409 and hide the proof.
        """
        db = _RaceDB()
        core = _Core()
        _patch(monkeypatch, db, core)
        monkeypatch.setattr(
            moderation, "_assert_admin_target_hierarchy_at_write", lambda *a: None
        )
        monkeypatch.setattr(
            admin_users, "_assert_hierarchy_at_write", lambda *a: None
        )

        asyncio.run(moderation.block_user(_body(str(TARGET_ID)), _request()))

        assert db.race_landed is True
        assert core.blocked == [TARGET_ID], "pre-fix code must fail this race"

    def test_no_race_still_allows_downward_ban(self, monkeypatch):
        db = _RaceDB(promote=False)
        core = _Core()
        _patch(monkeypatch, db, core)

        result = asyncio.run(moderation.block_user(_body(str(TARGET_ID)), _request()))

        assert db.race_landed is False
        assert result.success is True
        assert core.blocked == [TARGET_ID]

    def test_ordinary_user_target_is_not_hierarchy_gated(self, monkeypatch):
        db = _RaceDB(promote=False)
        db.conn.execute("DELETE FROM admin_users WHERE id = ?", (TARGET_ID,))
        db.conn.commit()
        core = _Core()
        _patch(monkeypatch, db, core)

        asyncio.run(moderation.block_user(_body(str(TARGET_ID)), _request()))

        assert core.blocked == [TARGET_ID]


class TestUnblockUserHierarchyRace:
    def test_promoted_target_is_not_unbanned(self, monkeypatch):
        db = _RaceDB(pre_blocked=True)
        core = _Core()
        _patch(monkeypatch, db, core)

        with pytest.raises(HTTPException) as exc:
            asyncio.run(moderation.unblock_user(TARGET_ID, _request()))

        assert db.race_landed is True
        assert _guard_ran(db) is True
        assert exc.value.status_code == 409
        assert core.unblocked == []
        assert db.is_blocked(TARGET_ID) is True, "ban must survive the stale unban"

    def test_no_race_still_allows_downward_unban(self, monkeypatch):
        db = _RaceDB(promote=False, pre_blocked=True)
        core = _Core()
        _patch(monkeypatch, db, core)

        asyncio.run(moderation.unblock_user(TARGET_ID, _request()))

        assert core.unblocked == [TARGET_ID]
        assert db.is_blocked(TARGET_ID) is False

    @pytest.mark.parametrize("raw", ["1_2", "١٢", "１２", -1, 0, True])
    def test_direct_caller_cannot_launder_id(self, monkeypatch, raw):
        db = _RaceDB(promote=False, pre_blocked=True)
        core = _Core()
        _patch(monkeypatch, db, core)

        with pytest.raises(HTTPException) as exc:
            asyncio.run(moderation.unblock_user(raw, _request()))

        assert exc.value.status_code == 400
        assert core.unblocked == []
        assert db.is_blocked(TARGET_ID) is True
