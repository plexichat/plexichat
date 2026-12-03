"""SECURITY: system messages must not inflate unread counts.

System messages are stored with ``author_id = 0`` and ``message_type =
'system'``. The unread aggregations only excluded the viewer's own author id,
so every system event in a conversation incremented the badge. These tests run
the repository's real SQL against an in-memory SQLite database: they fail on
the pre-fix query and pass only when system rows are excluded.
"""

import sqlite3

from src.core.messaging.repositories.message_status import MessageStatusRepository


class _DB:
    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(
            """
            CREATE TABLE msg_participants (
                user_id INTEGER, conversation_id INTEGER,
                last_read_message_id INTEGER, joined_at INTEGER NOT NULL
            );
            CREATE TABLE msg_messages (
                id INTEGER, conversation_id INTEGER, author_id INTEGER,
                message_type TEXT NOT NULL DEFAULT 'text', deleted INTEGER DEFAULT 0,
                created_at INTEGER NOT NULL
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


def _seeded_repo():
    db = _DB()
    db.conn.executemany(
        "INSERT INTO msg_participants VALUES (?, ?, ?, ?)",
        [(42, 1, 0, 1_000), (99, 2, None, 1_000)],
    )
    # conv 1: one genuine unread, two system events, own message, deleted, and
    # one message sent before user 42 joined the conversation (history a member
    # added later must not be billed as unread).
    # conv 2: only a system event after last_read -> must count zero.
    db.conn.executemany(
        "INSERT INTO msg_messages VALUES (?, ?, ?, ?, ?, ?)",
        [
            (9, 1, 7, "text", 0, 900),
            (10, 1, 7, "text", 0, 2_000),
            (11, 1, 0, "system", 0, 2_000),
            (12, 1, 0, "system", 0, 2_000),
            (13, 1, 42, "text", 0, 2_000),
            (14, 1, 8, "text", 1, 2_000),
            (20, 2, 0, "system", 0, 2_000),
        ],
    )
    db.conn.commit()
    return MessageStatusRepository(db)


def test_single_conversation_unread_excludes_system_messages():
    assert _seeded_repo().get_unread_count(42, 1) == 1


def test_all_unread_counts_exclude_system_messages():
    assert _seeded_repo().get_all_unread_counts(42) == {1: 1}


def test_conversation_with_only_system_messages_has_zero_unread():
    repo = _seeded_repo()
    assert repo.get_unread_count(99, 2) == 0
    assert repo.get_all_unread_counts(99).get(2, 0) == 0
