"""Regression: the conversation-list cursor must follow the activity order.

The listing is ordered by ``COALESCE(last_message_at, created_at) DESC`` but
``before_id`` used to be applied as a bare ``c.id < ?``. The cursor was
therefore a boundary in a *different* order than the page: a conversation
with an old id but fresh activity is repeated on the next page, and an
unseen conversation with a newer id is skipped entirely. ``last_message_at``
is rewritten by whichever API worker delivers a message, so the two orders
routinely disagree in a multi-worker deployment.

The page must continue strictly after the anchor row in the same
(activity, id) order the listing uses, and equal activity values must be
tie-broken by id so a boundary inside a tie cannot drop a row either.
"""

import sqlite3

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
            """
        )

    def fetch_all(self, sql, params=()):
        self.queries.append((sql, tuple(params or ())))
        cur = self._conn.execute(sql, tuple(params or ()))
        return [dict(row) for row in cur.fetchall()]

    def fetch_one(self, sql, params=()):
        self.queries.append((sql, tuple(params or ())))
        cur = self._conn.execute(sql, tuple(params or ()))
        row = cur.fetchone()
        return dict(row) if row is not None else None


def _seed(db, rows, user_id=1):
    """rows: (id, created_at, last_message_at)."""
    pid = 0
    for conv_id, created_at, last_message_at in rows:
        db._conn.execute(
            "INSERT INTO msg_conversations"
            " (id, conversation_type, created_at, last_message_at)"
            " VALUES (?, 'dm', ?, ?)",
            (conv_id, created_at, last_message_at),
        )
        pid += 1
        db._conn.execute(
            "INSERT INTO msg_participants (id, conversation_id, user_id)"
            " VALUES (?, ?, ?)",
            (pid, conv_id, user_id),
        )
    db._conn.commit()


def _walk(repo, user_id=1, limit=2):
    seen = []
    cursor = None
    for _ in range(20):
        page = repo.get_user_conversations(user_id, limit=limit, before_id=cursor)
        if not page:
            break
        seen.extend(row["id"] for row in page)
        cursor = page[-1]["id"]
    return seen


def test_cursor_continues_in_activity_order_not_id_order():
    db = _SqliteDB()
    # Activity order (300, 200, 100) is the reverse of id order (100, 101, 102).
    _seed(db, [(100, 1, 300), (101, 2, 200), (102, 3, 100)])
    repo = ConversationRepository(db)

    full = [row["id"] for row in repo.get_user_conversations(1, limit=10)]
    assert full == [100, 101, 102]

    seen = _walk(repo)
    # The id-only cursor repeated 100 and never returned 102.
    assert seen == full
    assert len(seen) == len(set(seen))


def test_cursor_tiebreak_with_equal_activity_drops_nothing():
    db = _SqliteDB()
    # 200 and 201 share the same activity; 202 is older but has the largest id.
    _seed(db, [(200, 1, 500), (201, 2, 500), (202, 3, 400)])
    repo = ConversationRepository(db)

    full = [row["id"] for row in repo.get_user_conversations(1, limit=10)]
    assert full == [201, 200, 202]

    seen = _walk(repo, limit=1)
    assert seen == full


def test_null_activity_falls_back_to_created_at_for_the_cursor():
    db = _SqliteDB()
    # No messages yet: the sort key is created_at. Id order still disagrees.
    _seed(db, [(300, 900, None), (301, 500, None)])
    repo = ConversationRepository(db)

    full = [row["id"] for row in repo.get_user_conversations(1, limit=10)]
    assert full == [300, 301]

    seen = _walk(repo, limit=1)
    assert seen == full


def test_unknown_anchor_yields_no_page_instead_of_restarting():
    db = _SqliteDB()
    _seed(db, [(100, 1, 300), (101, 2, 200)])
    repo = ConversationRepository(db)

    # A cursor for a deleted conversation cannot be positioned in the order;
    # fail closed rather than silently re-serving the first page.
    assert repo.get_user_conversations(1, limit=10, before_id=999) == []
