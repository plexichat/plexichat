"""SEC-155: cancel_scheduled_message must recheck its authority in SQL.

The service reads ``author_id``/``status`` in one statement and used to write
with ``WHERE id = ?`` only. A concurrent reassignment (or dispatch claim)
between those statements let a stale caller cancel somebody else's message.
These tests inject that rotation with in-memory SQLite.
"""

import sqlite3

import pytest


def _make_db():
    conn = sqlite3.connect(":memory:")
    conn.execute(
        """CREATE TABLE msg_scheduled (
               id INTEGER PRIMARY KEY,
               conversation_id INTEGER NOT NULL,
               author_id INTEGER NOT NULL,
               content TEXT NOT NULL,
               scheduled_at INTEGER NOT NULL,
               status TEXT NOT NULL,
               message_id INTEGER,
               created_at INTEGER NOT NULL,
               updated_at INTEGER NOT NULL,
               attachments TEXT
           )"""
    )
    conn.execute(
        """INSERT INTO msg_scheduled
           (id, conversation_id, author_id, content, scheduled_at, status,
            message_id, created_at, updated_at, attachments)
           VALUES (5, 2, 1, 'hello', 1700000000000, 'pending', NULL,
                   1699999900000, 1699999900000, NULL)"""
    )
    conn.commit()
    return conn


class _SqliteDB:
    """Minimal fetch_one/execute adapter over an in-memory SQLite connection."""

    def __init__(self, conn):
        self.conn = conn

    def fetch_one(self, sql, params=()):
        cur = self.conn.execute(sql, params)
        row = cur.fetchone()
        cur.close()
        return row

    def fetch_all(self, sql, params=()):
        return list(self.conn.execute(sql, params).fetchall())

    def execute(self, sql, params=(), auto_commit=True):
        cur = self.conn.execute(sql, params)
        self.conn.commit()
        return cur


class _RotateOnWriteDB(_SqliteDB):
    """Simulate a sibling worker rotating the row after our SELECT."""

    def __init__(self, conn, rotate_sql):
        super().__init__(conn)
        self.rotate_sql = rotate_sql
        self.rotated = False

    def execute(self, sql, params=(), auto_commit=True):
        if not self.rotated and sql.lstrip().upper().startswith("UPDATE"):
            self.rotated = True
            super().execute(self.rotate_sql, ())
        return super().execute(sql, params, auto_commit)


def _service(db):
    from src.core.messaging.services.scheduled import ScheduledMessageService

    return ScheduledMessageService(db)


def _row(conn):
    return conn.execute(
        "SELECT author_id, status, message_id FROM msg_scheduled WHERE id = 5"
    ).fetchone()


@pytest.mark.messaging
def test_author_rotation_between_read_and_write_denies_cancel():
    conn = _make_db()
    db = _RotateOnWriteDB(
        conn, "UPDATE msg_scheduled SET author_id = 2 WHERE id = 5"
    )
    service = _service(db)

    with pytest.raises(PermissionError):
        service.cancel_scheduled_message(5, 1)

    assert _row(conn) == (2, "pending", None)


@pytest.mark.messaging
def test_dispatch_rotation_between_read_and_write_denies_cancel():
    conn = _make_db()
    db = _RotateOnWriteDB(
        conn,
        "UPDATE msg_scheduled SET status = 'dispatching', message_id = 99 "
        "WHERE id = 5",
    )
    service = _service(db)

    with pytest.raises(PermissionError):
        service.cancel_scheduled_message(5, 1)

    assert _row(conn) == (1, "dispatching", 99)


@pytest.mark.messaging
def test_cancel_still_succeeds_without_rotation():
    conn = _make_db()
    service = _service(_SqliteDB(conn))

    assert service.cancel_scheduled_message(5, 1) is True
    assert _row(conn)[1] == "cancelled"
