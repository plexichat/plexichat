"""Channel thread cascade binds a bounded IN list per statement.

``ThreadManager.delete_threads_for_channel`` built one ``IN (...)`` from
every thread id of the channel for each of its three cleanup statements.
Threads per channel are not capped, and SQLite builds bind as few as 999
variables per statement, so a long-lived channel could make the whole
cascade fail with "too many SQL variables" -- after the channel row was
already tombstoned, leaving the threads behind. The statements now run in
500-id chunks inside the same transaction.

Call-shape assertions only: no timing, no network.
"""

import pytest

from src.core.threads.manager import ThreadManager

pytestmark = [pytest.mark.unit, pytest.mark.threads]

CHANNEL = 9
CHUNK = 500


class _Cursor:
    rowcount = 1

    def close(self):
        return None


class _DB:
    def __init__(self, thread_ids):
        self.thread_ids = thread_ids
        self.executed = []
        self.begins = 0
        self.commits = 0
        self.rollbacks = 0

    def fetch_all(self, sql, params=()):
        assert "FROM thread_threads WHERE channel_id = ?" in " ".join(sql.split())
        assert params == (CHANNEL,)
        return [{"id": tid} for tid in self.thread_ids]

    def execute(self, sql, params=()):
        self.executed.append((" ".join(sql.split()), tuple(params)))
        return _Cursor()

    def begin_transaction(self):
        self.begins += 1

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


@pytest.fixture(autouse=True)
def _no_cache(monkeypatch):
    monkeypatch.setattr("src.core.database.cache_delete", lambda *a, **k: None)


def _manager(db):
    return ThreadManager(db)


def test_cascade_chunks_every_statement():
    ids = list(range(1, 1204))
    db = _DB(ids)
    deleted = _manager(db).delete_threads_for_channel(CHANNEL)

    assert deleted == ids
    assert (db.begins, db.commits, db.rollbacks) == (1, 1, 0)

    expected_sizes = [CHUNK, CHUNK, len(ids) - 2 * CHUNK]
    assert len(db.executed) == 3 * len(expected_sizes)

    for start in range(0, len(db.executed), 3):
        group = db.executed[start : start + 3]
        size = expected_sizes[start // 3]
        assert [len(params) for _, params in group] == [size, size, size]
        assert "DELETE FROM thread_messages WHERE thread_id IN" in group[0][0]
        assert "DELETE FROM thread_members WHERE thread_id IN" in group[1][0]
        assert "UPDATE thread_threads SET deleted = 1" in group[2][0]

    covered = [
        tid
        for sql, params in db.executed
        if sql.startswith("DELETE FROM thread_messages")
        for tid in params
    ]
    assert covered == ids


def test_small_channel_keeps_one_statement_per_table():
    ids = [11, 12, 13]
    db = _DB(ids)
    deleted = _manager(db).delete_threads_for_channel(CHANNEL)

    assert deleted == ids
    assert len(db.executed) == 3
    assert [params for _, params in db.executed] == [tuple(ids)] * 3
