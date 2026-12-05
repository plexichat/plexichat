"""Force-password-change must re-assert hierarchy at the write, not just before it.

Every other admin-targeting route (admin_user.update/delete/toggle_status,
ban/unban, lock/unlock, force-logout) binds its mutation to a write-time
comparison of actor/target role positions. ``core.admin.force_password_change``
only sampled the hierarchy once up front through the cached
``can_manage_admin`` and then let ``force_password_change_target`` issue a bare
``UPDATE admin_users SET force_password_change = 1 WHERE id = ?``.

A target promoted between that read and the write was still rotated (and had
every live admin session evicted) by an actor who no longer outranked it. This
test lands the promotion exactly in that window and proves the old code took
the escalating write.
"""

import pytest

import src.core.admin as admin_core
from src.core.admin.permissions import invalidate_position_cache

pytestmark = [pytest.mark.security, pytest.mark.unit]

SCHEMA = """
CREATE TABLE admin_users (
  id INTEGER PRIMARY KEY, username TEXT, force_password_change INTEGER DEFAULT 0
);
CREATE TABLE admin_roles (
  id INTEGER PRIMARY KEY, name TEXT, position INTEGER DEFAULT 0, is_system INTEGER DEFAULT 0
);
CREATE TABLE admin_role_assignments (
  admin_id INTEGER NOT NULL, role_id INTEGER NOT NULL,
  PRIMARY KEY (admin_id, role_id)
);
CREATE TABLE admin_sessions (admin_id INTEGER, token TEXT);
"""


class _RaceDB:
    """SQLite-backed db double that promotes the target at the gate->write cut.

    ``fetch_one`` detects the hierarchy read of the target's (benign) position
    and, after returning it, immediately raises that position above the actor.
    The position cache is dropped so any write-time re-check sees the new rank.
    """

    def __init__(self):
        import sqlite3

        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.execute(
            "INSERT INTO admin_users (id, username) VALUES (1, 'actor'), (2, 'target')"
        )
        self.conn.execute(
            "INSERT INTO admin_roles (id, name, position) "
            "VALUES (10, 'actor-role', 100), (20, 'target-role', 50), "
            "(30, 'promoted-role', 150)"
        )
        self.conn.execute("INSERT INTO admin_role_assignments VALUES (1, 10), (2, 20)")
        self.conn.execute("INSERT INTO admin_sessions VALUES (2, 'target-token')")
        self.conn.commit()

        self.race_landed = False
        self.executed = []

    def fetch_one(self, sql, params=()):
        normalized = " ".join(sql.split())
        row = self.conn.execute(sql, params or ()).fetchone()
        result = (
            {key: row[key] for key in row.keys()}
            if row is not None and hasattr(row, "keys")
            else row
        )
        if (
            "MAX(r.position)" in normalized
            and params
            and int(params[0]) == 2
            and not self.race_landed
        ):
            # The gate just observed target position 50 (below the actor's
            # 100). Promote it to 150 before the write runs; the actor is no
            # longer allowed to touch this admin.
            self.conn.execute("DELETE FROM admin_role_assignments WHERE admin_id = 2")
            self.conn.execute("INSERT INTO admin_role_assignments VALUES (2, 30)")
            self.conn.commit()
            invalidate_position_cache()
            self.race_landed = True
        return result

    def execute(self, sql, params=()):
        normalized = " ".join(sql.split())
        self.executed.append((normalized, tuple(params or ())))
        return self.conn.execute(sql, params or ())

    def begin_transaction(self):
        self.conn.execute("BEGIN")

    def commit(self):
        self.conn.commit()

    def rollback(self):
        self.conn.rollback()

    def flag(self, admin_id):
        return self.conn.execute(
            "SELECT force_password_change FROM admin_users WHERE id = ?", (admin_id,)
        ).fetchone()[0]


@pytest.fixture
def race(monkeypatch):
    db = _RaceDB()
    monkeypatch.setattr(admin_core, "_get_db", lambda: db)
    monkeypatch.setattr(admin_core, "_setup_complete", True, raising=False)
    # Audit is orthogonal to the hierarchy decision; keep the happy path alive.
    monkeypatch.setattr(
        "src.core.admin.permissions.log_admin_action", lambda *a, **kw: True
    )
    return db


def test_promoted_target_is_not_rotated_or_evicted(race):
    ok, message = admin_core.force_password_change(1, 2, "10.0.0.1")

    # Non-vacuous: the race really landed and the target really outranks the
    # actor by the time the write executes.
    assert race.race_landed is True
    assert race.flag(2) == 0, "a target above the actor must not be rotated"

    # Fail closed: refuse with a message, and do not revoke the superior
    # admin's live sessions either (that is the eviction half of the attack).
    assert ok is False, message
    assert message
    assert all(
        not sql.startswith("DELETE FROM admin_sessions")
        for sql, _params in race.executed
    )


def test_equal_and_lower_targets_remain_authorized(monkeypatch):
    """Control: a genuine downward mutation still works when no race lands."""
    db = _RaceDB()
    # Remove the promotion trigger so the target stays below the actor.
    db.race_landed = True
    monkeypatch.setattr(admin_core, "_get_db", lambda: db)
    monkeypatch.setattr(
        "src.core.admin.permissions.log_admin_action", lambda *a, **kw: True
    )

    ok, message = admin_core.force_password_change(1, 2, "10.0.0.1")

    assert ok is True, message
    assert db.flag(2) == 1


@pytest.mark.parametrize("raw", ["1_2", "١٢", "１２", "-1", True, 0])
def test_core_rejects_non_canonical_ids(monkeypatch, raw):
    """Direct core callers get the same strict snowflake gate as the route."""
    db = _RaceDB()
    db.race_landed = True
    monkeypatch.setattr(admin_core, "_get_db", lambda: db)
    monkeypatch.setattr(
        "src.core.admin.permissions.log_admin_action", lambda *a, **kw: True
    )

    ok, message = admin_core.force_password_change(1, raw)

    assert ok is False
    assert message
    assert db.flag(2) == 0
    assert not any("UPDATE admin_users" in sql for sql, _ in db.executed)


def test_core_denies_self_target(monkeypatch):
    """A self-targeted rotation is refused without touching any row."""
    db = _RaceDB()
    db.race_landed = True
    monkeypatch.setattr(admin_core, "_get_db", lambda: db)
    monkeypatch.setattr(
        "src.core.admin.permissions.log_admin_action", lambda *a, **kw: True
    )

    ok, message = admin_core.force_password_change(2, 2)

    assert ok is False
    assert message
    assert db.flag(2) == 0
    assert not any("UPDATE admin_users" in sql for sql, _ in db.executed)
