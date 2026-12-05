"""Deleting a poll must roll back the whole cascade on a failed child write.

``LifecycleMixin.delete_poll`` used to issue four back-to-back autocommit
DELETEs (SQLite runs with ``isolation_level=None``). A failure on any DELETE
after the first left the poll half-deleted: child rows already committed while
the poll header (or other children) survived. The caller saw an error, yet the
stored poll was inconsistent. All cascade writes must share one transaction.
"""

import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.polls.manager.lifecycle import LifecycleMixin

pytestmark = pytest.mark.unit

SCHEMA = """
CREATE TABLE poll_polls (
    id INTEGER PRIMARY KEY, message_id INTEGER NOT NULL,
    question TEXT NOT NULL, created_by INTEGER NOT NULL, created_at INTEGER NOT NULL
);
CREATE TABLE poll_options (
    id INTEGER PRIMARY KEY, poll_id INTEGER NOT NULL, text TEXT NOT NULL, position INTEGER
);
CREATE TABLE poll_votes (
    id INTEGER PRIMARY KEY, poll_id INTEGER NOT NULL, option_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL, voted_at INTEGER NOT NULL
);
CREATE TABLE poll_voters (
    poll_id INTEGER NOT NULL, user_id INTEGER NOT NULL, voted_at INTEGER NOT NULL,
    PRIMARY KEY (poll_id, user_id)
);
"""


class _DB:
    """SQLite double with real transaction control (production parity)."""

    def __init__(self):
        self.conn = sqlite3.connect(":memory:", isolation_level=None)
        self.conn.executescript(SCHEMA)
        self.conn.execute(
            "INSERT INTO poll_polls (id, message_id, question, created_by, created_at) "
            "VALUES (7, 70, 'Q', 1, 100)"
        )
        self.conn.execute(
            "INSERT INTO poll_options (id, poll_id, text, position) VALUES (1, 7, 'A', 0)"
        )
        self.conn.execute(
            "INSERT INTO poll_votes (id, poll_id, option_id, user_id, voted_at) "
            "VALUES (1, 7, 1, 1, 100)"
        )
        self.conn.execute(
            "INSERT INTO poll_voters (poll_id, user_id, voted_at) VALUES (7, 1, 100)"
        )
        self.fail_on = None

    def execute(self, sql, params=()):
        if self.fail_on and self.fail_on in sql:
            raise sqlite3.OperationalError("simulated cascade write failure")
        return self.conn.execute(sql, params or ())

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


def _call_delete(db):
    poll = SimpleNamespace(id=7, message_id=70, created_by=1)
    fake_self = SimpleNamespace(
        _db=db,
        get_poll=lambda poll_id, user_id: poll,
        _invalidate_poll_read_cache=lambda poll_id: None,
    )
    with patch("src.core.polls.manager.lifecycle.require_poll_post_access"):
        LifecycleMixin.delete_poll(fake_self, 1, 7)


def test_delete_poll_rolls_back_all_child_deletes_on_failed_later_write():
    db = _DB()
    db.fail_on = "DELETE FROM poll_voters"
    with pytest.raises(sqlite3.OperationalError):
        _call_delete(db)
    # The first DELETE (poll_votes) must not have been committed on its own.
    assert db.count("poll_votes", "poll_id = 7") == 1, (
        "poll_votes committed before the failing write; cascade not atomic"
    )
    assert db.count("poll_polls", "id = 7") == 1


def test_delete_poll_success_removes_all_rows():
    db = _DB()
    _call_delete(db)
    assert db.count("poll_votes", "poll_id = 7") == 0
    assert db.count("poll_voters", "poll_id = 7") == 0
    assert db.count("poll_options", "poll_id = 7") == 0
    assert db.count("poll_polls", "id = 7") == 0
