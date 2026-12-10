"""Read acks write the receipt rows and the read position in ONE transaction.

``MessageStatusService.mark_read`` / ``mark_read_bulk`` used to let the status
write and the participant ``last_read`` update autocommit separately (SQLite
runs with ``isolation_level=None``). Every ack therefore paid two fsync/commit
boundaries and could leave the receipts advanced while the read position was
still stale. Both writes now run inside a single begin/commit pair, with the
participant UPDATE first so the transaction takes the write lock before the
receipt SELECT (a deferred read->write upgrade can hit SQLITE_BUSY_SNAPSHOT).

Call-count assertions only (no timing): these pin the number of transaction
boundaries and that neither write runs outside the transaction.
"""

from types import SimpleNamespace

import pytest

from src.core.messaging.services.message_status import MessageStatusService

pytestmark = [pytest.mark.unit, pytest.mark.messaging]

USER = 61001
CONV = 701
UP_TO = 500


class _SpyDB:
    """Mimics the real DB: auto_commit only commits outside a transaction."""

    def __init__(self):
        self.in_transaction = False
        self.txn_begins = 0
        self.commits = 0
        self.rollbacks = 0
        self.implicit_commits = 0

    def begin_transaction(self):
        self.txn_begins += 1
        self.in_transaction = True

    def commit(self):
        self.commits += 1
        self.in_transaction = False

    def rollback(self):
        self.rollbacks += 1
        self.in_transaction = False

    def execute(self, query, params=(), auto_commit=True):
        if auto_commit and not self.in_transaction:
            self.implicit_commits += 1
        return SimpleNamespace(rowcount=1)

    def execute_many(self, query, params_list, auto_commit=True):
        if auto_commit and not self.in_transaction:
            self.implicit_commits += 1
        return SimpleNamespace(rowcount=len(list(params_list)))


class _StatusRepo:
    def __init__(self, db):
        self.db = db
        self.saw_in_transaction = None

    def batch_mark_read(
        self,
        user_id,
        conversation_id,
        up_to_message_id,
        timestamp,
        auto_commit=True,
        start_from_id=None,
    ):
        self.saw_in_transaction = self.db.in_transaction
        self.db.execute_many("INSERT INTO msg_message_status ...", [], auto_commit)
        return 0

    def batch_mark_read_bulk(self, user_id, ranges, timestamp, auto_commit=True):
        self.saw_in_transaction = self.db.in_transaction
        self.db.execute_many("INSERT INTO msg_message_status ...", [], auto_commit)
        return {conv: 1 for conv, _, _ in ranges}

    def get_read_receipts_enabled(self, conversation_ids):
        return {int(cid): True for cid in conversation_ids}


class _ParticipantRepo:
    def __init__(self, db):
        self.db = db
        self.saw_in_transaction = None

    def update_last_read(
        self,
        conversation_id,
        user_id,
        last_read_message_id,
        last_read_at,
        auto_commit=True,
    ):
        self.saw_in_transaction = self.db.in_transaction
        self.db.execute("UPDATE msg_participants ...", (), auto_commit)

    def update_last_read_bulk(self, updates, auto_commit=True):
        self.saw_in_transaction = self.db.in_transaction
        self.db.execute_many("UPDATE msg_participants ...", list(updates), auto_commit)

    def get_last_read_positions(self, user_id, conversation_ids):
        return {int(cid): 0 for cid in conversation_ids}


class _ParticipantSvc:
    def get_participant(self, conversation_id, user_id):
        return SimpleNamespace(last_read_message_id=0)

    def are_participants_bulk(self, conversation_ids, user_id):
        return {int(cid): True for cid in conversation_ids}


class _MessageRepo:
    def get_max_ids_in_conversations(self, conversation_ids):
        return {int(cid): UP_TO for cid in conversation_ids}


def _service():
    db = _SpyDB()
    status_repo = _StatusRepo(db)
    participant_repo = _ParticipantRepo(db)
    settings = SimpleNamespace(read_receipts_enabled=True)
    svc = MessageStatusService(
        db,
        _ParticipantSvc(),
        SimpleNamespace(get_message_settings=lambda uid: settings),
    )
    svc._repo = status_repo
    svc._participant_repo = participant_repo
    svc._message_repo = _MessageRepo()
    svc._get_servers_module = lambda: None
    svc._invalidate_unread_counts = lambda uid: None
    svc._invalidate_bulk_read_cache = lambda uid, cids: None
    return db, status_repo, participant_repo, svc


def test_mark_read_commits_once_and_writes_inside_transaction():
    db, status_repo, participant_repo, svc = _service()

    assert svc.mark_read(USER, CONV, UP_TO) == 0

    assert db.txn_begins == 1
    assert db.commits == 1
    assert db.rollbacks == 0
    assert db.implicit_commits == 0
    assert participant_repo.saw_in_transaction is True
    assert status_repo.saw_in_transaction is True


def test_mark_read_bulk_commits_once_and_writes_inside_transaction():
    db, status_repo, participant_repo, svc = _service()

    counts = svc.mark_read_bulk(USER, [(CONV, UP_TO)])

    assert counts == {CONV: 1}
    assert db.txn_begins == 1
    assert db.commits == 1
    assert db.rollbacks == 0
    assert db.implicit_commits == 0
    assert participant_repo.saw_in_transaction is True
    assert status_repo.saw_in_transaction is True


def test_mark_read_rolls_back_both_writes_when_receipt_write_fails():
    db, status_repo, participant_repo, svc = _service()

    def _fail(*args, **kwargs):
        raise RuntimeError("receipt write failed")

    status_repo.batch_mark_read = _fail

    with pytest.raises(RuntimeError):
        svc.mark_read(USER, CONV, UP_TO)

    assert db.txn_begins == 1
    assert db.commits == 0
    assert db.rollbacks == 1
    assert db.implicit_commits == 0
