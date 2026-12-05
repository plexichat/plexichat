"""Conversation list must not aggregate participant counts for the whole table.

``get_user_conversations`` used to LEFT JOIN a
``(SELECT conversation_id, COUNT(*) FROM msg_participants GROUP BY
conversation_id)`` subquery, so every DM/conversation list read aggregated
participants for *every* conversation in the database even though the user
filter + LIMIT return at most one small page. The count is now a correlated
COUNT over the returned rows only (``idx_msg_participants_conv``), mirroring
``get_by_id`` in the same repository.
"""

import sqlite3

from src.core.messaging.models import ConversationType
from src.core.messaging.repositories.conversation import ConversationRepository


class _SqliteDB:
    """Minimal db shim satisfying BaseRepository._fetch_all."""

    def __init__(self) -> None:
        self._conn = sqlite3.connect(":memory:")
        self._conn.row_factory = sqlite3.Row
        self.queries = []
        self._conn.executescript(
            """
            CREATE TABLE msg_conversations (
                id INTEGER PRIMARY KEY,
                conversation_type TEXT,
                name TEXT,
                owner_id INTEGER,
                max_participants INTEGER,
                created_at INTEGER,
                updated_at INTEGER,
                last_message_id INTEGER,
                last_message_at INTEGER,
                encrypted INTEGER DEFAULT 0,
                deleted INTEGER DEFAULT 0,
                deleted_at INTEGER,
                metadata TEXT
            );
            CREATE TABLE msg_participants (
                id INTEGER PRIMARY KEY,
                conversation_id INTEGER NOT NULL,
                user_id INTEGER NOT NULL,
                joined_at INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX idx_msg_participants_conv
                ON msg_participants(conversation_id);
            """
        )

    def execute(self, sql, params=()):
        return self._conn.execute(sql, tuple(params or ()))

    def fetch_all(self, sql, params=()):
        self.queries.append(sql)
        cur = self._conn.execute(sql, tuple(params or ()))
        return [dict(row) for row in cur.fetchall()]


def _seed(db: _SqliteDB) -> None:
    convs = [
        # id, type, created_at, last_message_at, deleted
        (100, "dm", 10, 20, 0),
        (101, "group", 30, 40, 0),
        (102, "dm", 50, 60, 0),  # not user 1's conversation
        (103, "dm", 70, 80, 1),  # deleted
    ]
    db._conn.executemany(
        "INSERT INTO msg_conversations"
        " (id, conversation_type, created_at, last_message_at, deleted)"
        " VALUES (?, ?, ?, ?, ?)",
        convs,
    )
    parts = []
    pid = 0
    for conv_id, user_ids in (
        (100, [1, 2]),
        (101, [1, 2, 3]),
        (102, [10, 11, 12, 13, 14]),  # noise: must not be counted into the page
        (103, [1, 9]),
    ):
        for uid in user_ids:
            pid += 1
            parts.append((pid, conv_id, uid))
    db._conn.executemany(
        "INSERT INTO msg_participants (id, conversation_id, user_id) VALUES (?, ?, ?)",
        parts,
    )
    db._conn.commit()


def test_list_counts_only_page_rows_without_whole_table_group_by():
    db = _SqliteDB()
    _seed(db)
    repo = ConversationRepository(db)

    rows = repo.get_user_conversations(1, limit=10)

    # Semantics preserved: only user 1's live conversations, newest first,
    # with correct per-conversation participant counts.
    assert [row["id"] for row in rows] == [101, 100]
    assert {row["id"]: row["participant_count"] for row in rows} == {101: 3, 100: 2}

    # Perf shape: no whole-table GROUP BY aggregate; the count is correlated
    # to the (already user-filtered, LIMIT-clamped) page rows.
    sql = " ".join(db.queries[-1].split()).lower()
    assert "group by conversation_id" not in sql
    assert (
        "(select count(*) from msg_participants where conversation_id = c.id)"
        in sql
    )
    assert "as participant_count" in sql


def test_list_type_filter_still_applies():
    db = _SqliteDB()
    _seed(db)
    repo = ConversationRepository(db)

    rows = repo.get_user_conversations(
        1, limit=10, conversation_type=ConversationType.DM
    )

    assert [row["id"] for row in rows] == [100]
    assert rows[0]["participant_count"] == 2
