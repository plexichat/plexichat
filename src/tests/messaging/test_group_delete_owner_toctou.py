"""Group deletion must re-assert ownership at write time.

``ConversationService.delete_conversation`` reads the group's ``owner_id``
via ``get_conversation()`` and then issued a separate soft-delete UPDATE
keyed only by conversation id. A concurrent ownership transfer (for example
``leave_conversation`` promoting a successor) in that window let the former
owner delete a group that no longer belonged to them.

The write now carries the authoritative ownership predicate in its WHERE and
fails closed when it matches no row. These tests drive the real service and
repository against in-memory SQLite and land the transfer *after* the stale
read but *before* the mutating statement executes.
"""

import sqlite3
from unittest.mock import patch

import pytest

from src.core.messaging.exceptions import ConversationAccessDeniedError
from src.core.messaging.services.conversation import ConversationService

pytestmark = pytest.mark.unit

GROUP_ID = 1
OLD_OWNER = 7
NEW_OWNER = 99
OUTSIDER = 8


class _SQLiteDB:
    """sqlite3-backed DB double that can transfer ownership in the gap."""

    def __init__(self, race: bool):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(
            """
            CREATE TABLE msg_conversations (
              id INTEGER PRIMARY KEY, conversation_type TEXT, name TEXT,
              owner_id INTEGER, deleted INTEGER DEFAULT 0, deleted_at INTEGER,
              created_at INTEGER, updated_at INTEGER, max_participants INTEGER,
              last_message_id INTEGER, last_message_at INTEGER,
              encrypted INTEGER DEFAULT 0, metadata TEXT
            );
            CREATE TABLE msg_participants (
              id INTEGER PRIMARY KEY, conversation_id INTEGER, user_id INTEGER,
              role TEXT, joined_at INTEGER
            );
            """
        )
        self.conn.execute(
            "INSERT INTO msg_conversations "
            "(id, conversation_type, name, owner_id, created_at, updated_at, "
            " max_participants) VALUES (?, 'group', 'race group', ?, 1, 1, 100)",
            (GROUP_ID, OLD_OWNER),
        )
        self.conn.execute(
            "INSERT INTO msg_participants "
            "(id, conversation_id, user_id, role, joined_at) "
            "VALUES (1, ?, ?, 'owner', 1)",
            (GROUP_ID, OLD_OWNER),
        )
        self.race = race
        self.transferred = False

    def fetch_one(self, sql, params=()):
        return self.conn.execute(sql, params or ()).fetchone()

    def execute(self, sql, params=(), **kwargs):
        q = " ".join(sql.split()).lower()
        if (
            self.race
            and not self.transferred
            and q.startswith("update msg_conversations set deleted = 1")
        ):
            # The caller already passed the stale owner check. Land the
            # transfer immediately before the guarded write executes.
            self.conn.execute(
                "UPDATE msg_conversations SET owner_id = ? WHERE id = ?",
                (NEW_OWNER, GROUP_ID),
            )
            self.transferred = True
        return self.conn.execute(sql, params or ())

    def row(self):
        return self.conn.execute(
            "SELECT owner_id, deleted FROM msg_conversations WHERE id = ?",
            (GROUP_ID,),
        ).fetchone()


class _Participants:
    def is_participant(self, conversation_id, user_id):
        return True


def _service(db):
    return ConversationService(db, _Participants(), None, None)


def test_owner_transfer_between_read_and_delete_is_denied():
    db = _SQLiteDB(race=True)
    svc = _service(db)
    with patch("src.core.messaging.services.conversation.invalidate_pattern"):
        with pytest.raises(ConversationAccessDeniedError):
            svc.delete_conversation(OLD_OWNER, GROUP_ID)

    # The transfer won: the group survives and belongs to the new owner.
    row = db.row()
    assert row is not None
    assert int(row["owner_id"]) == NEW_OWNER
    assert int(row["deleted"]) == 0


def test_owner_can_still_delete_when_ownership_unchanged():
    """Guard against over-hardening: the legitimate owner delete still works."""
    db = _SQLiteDB(race=False)
    svc = _service(db)
    with patch("src.core.messaging.services.conversation.invalidate_pattern"):
        assert svc.delete_conversation(OLD_OWNER, GROUP_ID) is True

    row = db.row()
    assert int(row["owner_id"]) == OLD_OWNER
    assert int(row["deleted"]) == 1


def test_non_owner_cannot_delete_group():
    db = _SQLiteDB(race=False)
    svc = _service(db)
    with patch("src.core.messaging.services.conversation.invalidate_pattern"):
        with pytest.raises(ConversationAccessDeniedError):
            svc.delete_conversation(OUTSIDER, GROUP_ID)

    row = db.row()
    assert int(row["owner_id"]) == OLD_OWNER
    assert int(row["deleted"]) == 0
