"""Admin self-service password change must CAS against the verified hash.

``PasswordMixin.change_password`` selected ``admin_users.password_hash``,
verified the current password against that snapshot and then wrote the new
hash with an unconditional ``UPDATE ... WHERE id``. A sibling worker that
rotated the admin credential between the read and the write was ignored: the
stale verification overwrote the freshly rotated hash and then evicted the
sessions/synced auth_users for a decision that was no longer valid. The write
now re-asserts the exact verified hash in its WHERE and denies when the CAS
matches no row (or the driver cannot report a row count).

The tests use an in-memory SQLite database and inject the concurrent rotation
deterministically between the read and the write -- no sleeps or wall-clock
timing.
"""

import sqlite3

import pytest

from src.core.admin.auth import password_mixin as module
from src.core.admin.auth.password_mixin import PasswordMixin

pytestmark = [pytest.mark.unit, pytest.mark.security]

_ADMIN_ID = 159_001
_OLD_HASH = "hash_old"
_ROTATED_HASH = "hash_rotated"
_NEW_HASH = "hash_new"
_CORRECT = "correct-horse"


def _connection():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE admin_users (
            id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT,
            force_password_change INTEGER, last_password_change INTEGER,
            backup_codes TEXT, backup_codes_hash TEXT);
        CREATE TABLE admin_sessions (id INTEGER PRIMARY KEY, admin_id INTEGER, token TEXT);
        CREATE TABLE auth_users (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT);
        """
    )
    conn.execute(
        "INSERT INTO admin_users "
        "(id, username, password_hash, force_password_change, last_password_change) "
        "VALUES (?, ?, ?, 0, 0)",
        (_ADMIN_ID, "admin159", _OLD_HASH),
    )
    conn.execute("INSERT INTO admin_sessions VALUES (1, ?, 'live-token')", (_ADMIN_ID,))
    conn.execute("INSERT INTO auth_users VALUES (1, 'admin159', ?)", (_OLD_HASH,))
    conn.commit()
    return conn


class _RacingDB:
    """Real sqlite handle that interleaves a sibling rotation after the read."""

    def __init__(self, conn, rotate):
        self.conn = conn
        self.rotate = rotate
        self.rotated = False
        self.statements = []

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        if (
            self.rotate
            and not self.rotated
            and "FROM admin_users" in sql
            and "password_hash" in sql
        ):
            self.rotated = True
            # Sibling worker rotates the credential in the gap between the
            # verification snapshot and the write.
            self.conn.execute(
                "UPDATE admin_users SET password_hash = ? WHERE id = ?",
                (_ROTATED_HASH, _ADMIN_ID),
            )
            self.conn.commit()
        return row

    def execute(self, sql, params=()):
        self.statements.append((" ".join(sql.split()), tuple(params)))
        return self.conn.execute(sql, params)


class _AmbiguousCursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _AmbiguousRowcountDB(_RacingDB):
    """Reports a broken/unknown rowcount for the CAS write only."""

    def __init__(self, conn, rowcount):
        super().__init__(conn, rotate=False)
        self.rowcount = rowcount

    def execute(self, sql, params=()):
        normalized = " ".join(sql.split())
        if (
            normalized.startswith("UPDATE admin_users SET password_hash")
            and "WHERE id = ? AND password_hash = ?" in normalized
        ):
            self.statements.append((normalized, tuple(params)))
            return _AmbiguousCursor(self.rowcount)
        return super().execute(sql, params)


def _mixin(db, monkeypatch):
    """Wire the real method with only the unrelated collaborators stubbed."""

    def fake_verify(database, admin_id, current_password):
        # Keep the load-bearing read inside the collaborator so the race
        # injection fires exactly where the production snapshot is taken.
        row = database.fetch_one(
            "SELECT username, password_hash FROM admin_users WHERE id = ?", (admin_id,)
        )
        if not row:
            return False, None, "Admin user not found"
        if current_password != _CORRECT:
            return False, None, "Incorrect current password"
        return True, dict(row), ""

    monkeypatch.setattr(module, "_check_admin_password_budget", lambda admin_id: True)
    monkeypatch.setattr(module, "_verify_admin_password", fake_verify)
    monkeypatch.setattr(module, "_sync_password_to_auth_users", lambda *a, **k: None)
    monkeypatch.setattr("src.utils.encryption.hash_password", lambda pw: _NEW_HASH)
    mixin = PasswordMixin()
    mixin._db = db
    monkeypatch.setattr(mixin, "_validate_password_policy", lambda pw: (True, ""))
    return mixin


def _stored_hash(conn):
    return conn.execute(
        "SELECT password_hash FROM admin_users WHERE id = ?", (_ADMIN_ID,)
    ).fetchone()["password_hash"]


def _writes(db):
    return [(sql, params) for sql, params in db.statements if sql.startswith("UPDATE")]


def test_admin_password_change_denies_stale_snapshot(monkeypatch):
    conn = _connection()
    db = _RacingDB(conn, rotate=True)
    mixin = _mixin(db, monkeypatch)

    ok, message = mixin.change_password(_ADMIN_ID, _CORRECT, "New!Pass2026")

    assert db.rotated, "the concurrent rotation must land in the Race window"
    assert ok is False, (
        f"stale verification overwrote the rotated credential: {message}"
    )
    assert "concurrent" in message.lower()
    assert _stored_hash(conn) == _ROTATED_HASH, "rotated hash must survive"
    # No side effects may follow a failed CAS.
    assert not any("DELETE FROM admin_sessions" in sql for sql, _ in db.statements)
    assert not any(
        "UPDATE auth_users SET password_hash" in sql for sql, _ in db.statements
    )
    # Non-vacuous: the CAS really re-stated the verified hash as a parameter.
    cas = [
        (sql, params)
        for sql, params in _writes(db)
        if "WHERE id = ? AND password_hash = ?" in sql
    ]
    assert len(cas) == 1
    assert _OLD_HASH in cas[0][1]


def test_admin_password_change_succeeds_without_race(monkeypatch):
    conn = _connection()
    db = _RacingDB(conn, rotate=False)
    mixin = _mixin(db, monkeypatch)

    ok, message = mixin.change_password(_ADMIN_ID, _CORRECT, "New!Pass2026")

    assert ok is True, message
    assert _stored_hash(conn) == _NEW_HASH
    assert any("DELETE FROM admin_sessions" in sql for sql, _ in db.statements)


@pytest.mark.parametrize("rowcount", [None, -1, 0, True, False])
def test_admin_password_change_fails_closed_on_unknown_rowcount(monkeypatch, rowcount):
    conn = _connection()
    db = _AmbiguousRowcountDB(conn, rowcount)
    mixin = _mixin(db, monkeypatch)

    ok, message = mixin.change_password(_ADMIN_ID, _CORRECT, "New!Pass2026")

    assert ok is False, f"rowcount {rowcount!r} was treated as a won CAS"
    assert "concurrent" in message.lower()
    assert _stored_hash(conn) == _OLD_HASH
    assert not any("DELETE FROM admin_sessions" in sql for sql, _ in db.statements)
