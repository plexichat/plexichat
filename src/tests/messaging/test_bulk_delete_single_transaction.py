"""Bulk message delete opens ONE transaction for the whole batch.

``EditDeleteMixin.delete_messages_bulk`` used to let each per-row repository
delete autocommit (SQLite runs with isolation_level=None), so a batch of N
messages paid N fsync/commit boundaries. The delete loop now runs inside a
single begin/commit pair; the DB skips the statement-level commit while
``in_transaction`` is set, so every row write lands in the same transaction.
Per-row authorization, failed-id bookkeeping, cleanup and caller ordering are
unchanged, and an escaped error rolls the whole batch back.

Call-count assertions only (no timing): these check the number and order of
transaction boundaries and row writes.
"""

import pytest

from src.core.messaging.services.message import edit_delete as edit_delete_mod
from src.core.messaging.services.message.edit_delete import EditDeleteMixin

pytestmark = [pytest.mark.unit, pytest.mark.messaging]

VIEWER = 42
CONV = 9001
IDS = [1001, 1002, 1003, 9999]  # last id is absent from the store
DELETED = [1001, 1002, 1003]


class _Row(dict):
    """Dict-access row with the columns the bulk-delete loop reads."""


class _Cursor:
    rowcount = 1

    def close(self):
        return None


class _SpyDB:
    """Mimics the real DB: execute(auto_commit=True) only commits outside a txn."""

    def __init__(self):
        self.in_transaction = False
        self.txn_begins = 0
        self.commits = 0
        self.rollbacks = 0
        self.implicit_commits = 0
        self.events = []

    def begin_transaction(self):
        self.txn_begins += 1
        self.in_transaction = True
        self.events.append("begin")

    def commit(self):
        self.commits += 1
        self.in_transaction = False
        self.events.append("commit")

    def rollback(self):
        self.rollbacks += 1
        self.in_transaction = False
        self.events.append("rollback")

    def execute(self, query, params=None, auto_commit=True):
        if auto_commit and not self.in_transaction:
            self.implicit_commits += 1
        self.events.append(("exec", params[-1] if params else None))
        return _Cursor()


class _SpyRepo:
    def __init__(self, db, fail_commit=False):
        self.db = db
        self.fail_commit = fail_commit
        self.rows = {
            mid: _Row(id=mid, conversation_id=CONV, author_id=VIEWER, deleted=False)
            for mid in DELETED
        }
        self.soft_deleted = []

    def get_batch_by_ids(self, ids):
        return [self.rows[mid] for mid in ids if mid in self.rows]

    def get_by_id(self, mid):
        raise AssertionError("bulk path must use the batched row accessor")

    def begin_transaction(self):
        self.db.begin_transaction()

    def commit(self):
        if self.fail_commit:
            raise RuntimeError("commit failed")
        self.db.commit()

    def rollback(self):
        self.db.rollback()

    def soft_delete(self, mid, now):
        assert self.db.in_transaction, (
            "row delete must run inside the batch transaction"
        )
        self.soft_deleted.append(mid)
        # Default auto_commit=True, exactly like BaseRepository._execute.
        self.db.execute("UPDATE msg_messages SET deleted = 1 WHERE id = ?", (mid,))

    def hard_delete(self, mid):
        raise AssertionError("soft delete expected for these rows")


class _Participants:
    def is_participant(self, conversation_id, user_id):
        return True

    def get_participant(self, conversation_id, user_id):
        raise AssertionError("author path must not need a participant lookup")


class _Servers:
    # No backing channel: view gate is a no-op and moderator probe returns False.
    _setup_complete = False


def _service(monkeypatch, repo):
    svc = EditDeleteMixin(db=None)
    svc._repo = repo
    svc._participant_svc = _Participants()
    monkeypatch.setattr(edit_delete_mod, "_get_servers_module", lambda: _Servers())
    monkeypatch.setattr(
        edit_delete_mod, "_invalidate_unread_after_delete", lambda: None
    )
    monkeypatch.setattr(
        edit_delete_mod, "search_remove_from_index", lambda *a, **k: None
    )
    monkeypatch.setattr(edit_delete_mod, "cache_delete", lambda *a, **k: None)
    monkeypatch.setattr(
        "src.core.database.get_valkey_client", lambda: None, raising=False
    )
    monkeypatch.setattr(svc, "_cleanup_thread_links", lambda *a, **k: None)
    return svc


def test_bulk_delete_commits_once_for_whole_batch(monkeypatch):
    db = _SpyDB()
    repo = _SpyRepo(db)
    result = _service(monkeypatch, repo).delete_messages_bulk(VIEWER, IDS)

    assert db.txn_begins == 1
    assert db.commits == 1
    assert db.rollbacks == 0
    assert db.implicit_commits == 0
    assert db.events == [
        "begin",
        ("exec", 1001),
        ("exec", 1002),
        ("exec", 1003),
        "commit",
    ]
    assert repo.soft_deleted == DELETED
    assert result["success_count"] == 3
    assert result["deleted_ids"] == DELETED
    assert result["failed_ids"] == [9999]
    assert result["failed_count"] == 1


def test_bulk_delete_rolls_back_when_commit_fails(monkeypatch):
    db = _SpyDB()
    repo = _SpyRepo(db, fail_commit=True)

    with pytest.raises(RuntimeError, match="commit failed"):
        _service(monkeypatch, repo).delete_messages_bulk(VIEWER, IDS)

    assert db.txn_begins == 1
    assert db.commits == 0
    assert db.rollbacks == 1
    assert db.implicit_commits == 0
