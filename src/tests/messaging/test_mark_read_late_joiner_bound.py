"""PERF: a late joiner's first mark-read must not scan/write pre-join history.

BEFORE: ``batch_mark_read`` / ``batch_mark_read_bulk`` selected every
non-own, non-deleted message in the conversation (a late joiner has
``last_read_message_id IS NULL`` -> no ``start_from_id`` bound) and wrote one
read-status row per message, including the backlog predating their join --
even though the unread counts never billed that backlog
(``m.created_at >= p.joined_at`` in ``get_unread_count``). Opening one channel
in a long-lived server therefore paid an unbounded scan+write over its whole
history, and a server-wide bulk ack paid it per channel.

AFTER: both mark-read selects carry the same ``joined_at`` lower bound as the
unread predicate, so only post-join messages are scanned/receipted. Callers
with no participant row keep the legacy behaviour (LEFT JOIN, NULL bound).
"""

import sqlite3

import pytest

from src.core.messaging.repositories.message_status import MessageStatusRepository

_USER = 42
_CONV = 1
_JOINED_AT = 2_000


class _DB:
    """Minimal executor shim mirroring the real DB's dict-row surface."""

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(
            """
            CREATE TABLE msg_participants (
                id INTEGER PRIMARY KEY,
                conversation_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                joined_at INTEGER NOT NULL,
                last_read_message_id INTEGER
            );
            CREATE TABLE msg_messages (
                id INTEGER PRIMARY KEY,
                conversation_id INTEGER NOT NULL,
                author_id INTEGER NOT NULL,
                message_type TEXT NOT NULL DEFAULT 'text',
                deleted INTEGER DEFAULT 0,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE msg_message_status (
                id INTEGER PRIMARY KEY,
                message_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                status TEXT NOT NULL,
                timestamp INTEGER NOT NULL,
                UNIQUE (message_id, user_id)
            );
            """
        )

    def fetch_one(self, query, params=None):
        cur = self.conn.execute(query, params or ())
        row = cur.fetchone()
        cur.close()
        return dict(row) if row is not None else None

    def fetch_all(self, query, params=None):
        cur = self.conn.execute(query, params or ())
        rows = [dict(row) for row in cur.fetchall()]
        cur.close()
        return rows

    def execute_many(self, query, params_list, auto_commit=True):
        self.conn.executemany(query, params_list)
        self.conn.commit()

    def status_message_ids(self):
        cur = self.conn.execute(
            "SELECT message_id FROM msg_message_status ORDER BY message_id"
        )
        ids = [row[0] for row in cur.fetchall()]
        cur.close()
        return ids


def _seeded_repo():
    db = _DB()
    db.conn.execute(
        "INSERT INTO msg_participants VALUES (?, ?, ?, ?, ?)",
        (1, _CONV, _USER, _JOINED_AT, None),
    )
    db.conn.executemany(
        "INSERT INTO msg_messages VALUES (?, ?, ?, ?, ?, ?)",
        [
            (9, _CONV, 7, "text", 0, 900),  # pre-join backlog: never unread
            (10, _CONV, 7, "text", 0, _JOINED_AT),  # boundary: counts (>=)
            (11, _CONV, 7, "text", 0, 3_000),  # post-join unread
            (12, _CONV, _USER, "text", 0, 3_000),  # own message
            (13, _CONV, 8, "text", 1, 3_000),  # deleted
        ],
    )
    db.conn.commit()
    return _DB_repo(db), db


def _DB_repo(db):
    return MessageStatusRepository(db)


@pytest.mark.messaging
def test_batch_mark_read_skips_pre_join_history_for_late_joiner():
    repo, db = _seeded_repo()

    # No start_from_id: exactly the late-joiner shape (last_read is NULL).
    marked = repo.batch_mark_read(_USER, _CONV, None, timestamp=9_999)

    assert marked == 2
    assert db.status_message_ids() == [10, 11]


@pytest.mark.messaging
def test_batch_mark_read_bulk_skips_pre_join_history_for_late_joiner():
    repo, db = _seeded_repo()

    counts = repo.batch_mark_read_bulk(
        _USER, [(_CONV, None, 0)], timestamp=9_999
    )

    assert counts == {_CONV: 2}
    assert db.status_message_ids() == [10, 11]
