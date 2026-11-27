"""Group creation must roll back the header and participant rows on failure.

``ConversationService.create_group`` used to write the ``msg_conversations``
header and each ``msg_participants`` row as separate autocommit statements
(SQLite runs with ``isolation_level=None``). A failure on any participant INSERT
after the first left a half-created group: the header and earlier members were
already committed while the caller received an error. The caller could not tell
that a live group (and its granted memberships) existed. All writes must share
one transaction.
"""

import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.messaging.services.conversation import ConversationService

pytestmark = pytest.mark.unit

SCHEMA = """
CREATE TABLE msg_conversations (
    id INTEGER PRIMARY KEY,
    conversation_type TEXT NOT NULL,
    name TEXT,
    owner_id INTEGER,
    max_participants INTEGER,
    created_at INTEGER,
    updated_at INTEGER,
    encrypted INTEGER,
    metadata TEXT,
    deleted INTEGER DEFAULT 0
);
CREATE TABLE msg_participants (
    id INTEGER PRIMARY KEY,
    conversation_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    role TEXT NOT NULL,
    joined_at INTEGER NOT NULL
);
"""


class _DB:
    """SQLite double with real transaction control (production parity)."""

    def __init__(self, fail_on_second_participant=False):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.executescript(SCHEMA)
        self.fail_on_second_participant = fail_on_second_participant
        self.participant_adds = 0

    def execute(self, sql, params=(), **kwargs):
        return self.conn.execute(sql, tuple(params))

    def begin_transaction(self):
        self.conn.execute("BEGIN")

    def commit(self):
        self.conn.commit()

    def rollback(self):
        self.conn.rollback()

    def count(self, table, where):
        return self.conn.execute(
            "SELECT COUNT(*) FROM %s WHERE %s" % (table, where)
        ).fetchone()[0]


class _Repo:
    def __init__(self, db):
        self.db = db

    def create(
        self,
        conv_id,
        conversation_type,
        created_at,
        name=None,
        owner_id=None,
        max_participants=100,
        encrypted=False,
        **kwargs,
    ):
        ctype = (
            conversation_type.value
            if hasattr(conversation_type, "value")
            else conversation_type
        )
        self.db.execute(
            "INSERT INTO msg_conversations "
            "(id, conversation_type, name, owner_id, max_participants, "
            "created_at, updated_at, encrypted, metadata) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                conv_id,
                ctype,
                name,
                owner_id,
                max_participants,
                created_at,
                created_at,
                1 if encrypted else 0,
                None,
            ),
        )


class _ParticipantSvc:
    def __init__(self, db, fail_on_second):
        self.db = db
        self.fail_on_second = fail_on_second
        self.calls = 0

    def add_participant(self, conv_id, user_id, role):
        self.calls += 1
        if self.fail_on_second and self.calls == 2:
            raise sqlite3.OperationalError(
                "simulated participant INSERT failure"
            )
        r = role.value if hasattr(role, "value") else role
        self.db.execute(
            "INSERT INTO msg_participants "
            "(id, conversation_id, user_id, role, joined_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (100 + self.calls, conv_id, user_id, r, 1000),
        )


def _call_create_group(db, fail_on_second=False):
    ids = iter([1000, 1001, 1002])
    svc = SimpleNamespace(
        _db=db,
        _repo=_Repo(db),
        _participant_svc=_ParticipantSvc(db, fail_on_second),
        _user_settings_svc=SimpleNamespace(
            users_exist_batch=lambda ids_: {int(i): True for i in ids_}
        ),
        _content_filter_svc=SimpleNamespace(
            validate_content=lambda name: SimpleNamespace(
                valid=True, sanitized_content=name, issues=[]
            )
        ),
        _get_config=lambda key, default: default,
        _get_timestamp=lambda: 1000,
        _generate_id=lambda: next(ids),
        enforce_group_dm_privacy=lambda a, b: None,
        get_conversation=lambda cid, uid: SimpleNamespace(id=cid),
    )
    with patch(
        "src.core.messaging.services.conversation.get_encrypt_messages_default",
        return_value=False,
    ):
        return ConversationService.create_group(svc, 1, "Group", [2, 3])


def test_create_group_rolls_back_header_and_prior_members_on_failed_add():
    db = _DB(fail_on_second_participant=True)
    with pytest.raises(sqlite3.OperationalError):
        _call_create_group(db, fail_on_second=True)
    # The first participant insert must not have been left committed on its
    # own, and neither may the conversation header, after the failed add.
    assert db.count("msg_conversations", "id = 1000") == 0, (
        "conversation header committed despite failed group creation"
    )
    assert db.count("msg_participants", "conversation_id = 1000") == 0, (
        "partial participant roster committed despite failed group creation"
    )


def test_create_group_success_persists_header_and_all_members():
    db = _DB()
    conv = _call_create_group(db)
    assert conv.id == 1000
    assert db.count("msg_conversations", "id = 1000") == 1
    assert db.count("msg_participants", "conversation_id = 1000") == 3
