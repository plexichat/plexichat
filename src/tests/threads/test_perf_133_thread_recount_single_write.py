"""PERF-133: thread recount writes both counters in one statement.

``remove_message`` and ``unlink_deleted_message`` used to issue two separate
autocommitted UPDATEs against the same ``thread_threads`` row, one for
``message_count`` and one for ``last_message_at``. Both values derive from the
same pre-update row and the pruned ``thread_messages`` table, so a single
UPDATE is sufficient. These are call-count assertions only (no timing).
"""

import pytest

from src.core.threads.manager import ThreadManager
from src.core.threads.models import AutoArchiveDuration, ThreadState, ThreadType

pytestmark = pytest.mark.unit

_THREAD_ROW = {
    "id": 100,
    "channel_id": 200,
    "server_id": 300,
    "owner_id": 1,
    "name": "perf133",
    "thread_type": ThreadType.PUBLIC.value,
    "state": ThreadState.ACTIVE.value,
    "parent_message_id": None,
    "auto_archive_duration": AutoArchiveDuration.ONE_HOUR.value,
    "message_count": 2,
    "member_count": 1,
    "created_at": 1000,
    "archived_at": None,
    "last_message_at": 1000,
    "conversation_id": None,
    "locked": 0,
    "name_encrypted": None,
}


class _RecordingDB:
    """Minimal DB double that records every execute() call verbatim."""

    def __init__(self, links=()):
        self.links = [dict(link) for link in links]
        self.executed = []

    def fetch_one(self, sql, params=()):
        if "FROM thread_threads" in sql:
            return dict(_THREAD_ROW)
        if "FROM thread_messages" in sql and len(params) >= 2:
            for link in self.links:
                if int(link["message_id"]) == int(params[1]):
                    return dict(link)
        return None

    def fetch_all(self, sql, params=()):
        return [dict(link) for link in self.links]

    def execute(self, sql, params=()):
        self.executed.append((" ".join(sql.split()), tuple(params)))

    def recount_updates(self):
        return [
            (sql, params)
            for sql, params in self.executed
            if "UPDATE thread_threads" in sql and "message_count" in sql
        ]


def test_remove_message_writes_both_counters_in_one_update():
    db = _RecordingDB([
        {"id": 7, "thread_id": 100, "user_id": 1, "message_id": 55}
    ])
    mgr = ThreadManager(db)

    assert mgr.remove_message(1, 100, 55) is True

    recount = db.recount_updates()
    assert len(recount) == 1
    sql, params = recount[0]
    assert "last_message_at" in sql
    assert "message_count = MAX(message_count - 1, 0)" in sql
    assert params == (100,)
    assert not [
        s
        for s, _ in db.executed
        if "UPDATE thread_threads" in s and "SET last_message_at" in s
    ]


def test_unlink_deleted_message_writes_once_per_distinct_thread():
    links = [
        {"id": 1, "thread_id": 100, "message_id": 55},
        {"id": 2, "thread_id": 100, "message_id": 55},
        {"id": 3, "thread_id": 200, "message_id": 55},
        {"id": 4, "thread_id": 300, "message_id": 55},
    ]
    db = _RecordingDB(links)
    mgr = ThreadManager(db)

    assert mgr.unlink_deleted_message(55) == 4

    recount = db.recount_updates()
    assert len(recount) == 3
    assert [params[0] for _, params in recount] == [100, 200, 300]
    for sql, params in recount:
        assert "last_message_at" in sql
        assert len(params) == 1
    assert not [
        s
        for s, _ in db.executed
        if "UPDATE thread_threads" in s and "SET last_message_at" in s
    ]
