"""Regression: ``_commit_strict`` must not retry a COMMIT that already ended
the transaction.

A failed COMMIT does not always leave the transaction open. SQLite rolls the
transaction back on any non-BUSY COMMIT error, and PostgreSQL closes it on a
failed COMMIT. Retrying ``conn.commit()`` then is a no-op that "succeeds", so a
lost write was logged as committed on retry and ``execute()`` returned
normally. A retry is only meaningful while the driver still reports the
transaction open (e.g. SQLITE_BUSY); otherwise the original error must
propagate.
"""

import sqlite3

import pytest

from src.core.database.core.execution import DatabaseExecutionMixin


class _Monitor:
    def __init__(self):
        self.errors = []

    def record_error(self, name):
        self.errors.append(name)


class _StubDb(DatabaseExecutionMixin):
    """``_commit_strict`` only needs the monitor from the Database protocol."""

    def __init__(self):
        self.monitor = _Monitor()


class _CommitConn:
    """Connection whose COMMIT failures can leave the transaction open or not."""

    def __init__(self, outcomes, transaction_open_after_failure):
        self._outcomes = list(outcomes)
        self._transaction_open_after_failure = transaction_open_after_failure
        self.in_transaction = True
        self.commit_calls = 0

    def commit(self):
        self.commit_calls += 1
        outcome = self._outcomes.pop(0)
        if outcome is None:
            self.in_transaction = False
            return
        self.in_transaction = self._transaction_open_after_failure
        raise outcome


class _OpaqueConn:
    """Driver without an ``in_transaction`` attribute (pg8000-style)."""

    def __init__(self, outcomes):
        self._outcomes = list(outcomes)
        self.commit_calls = 0

    def commit(self):
        self.commit_calls += 1
        outcome = self._outcomes.pop(0)
        if outcome is not None:
            raise outcome


@pytest.mark.unit
def test_commit_not_retried_when_failure_ended_the_transaction():
    error = sqlite3.OperationalError("disk I/O error")
    conn = _CommitConn([error, None], transaction_open_after_failure=False)
    db = _StubDb()

    with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
        db._commit_strict(conn, "execute: UPDATE items SET id = 1")

    assert conn.commit_calls == 1, (
        "a COMMIT that already ended the transaction was retried; the retry "
        "is a no-op that reports the lost write as durable"
    )
    assert db.monitor.errors == ["OperationalError"]


@pytest.mark.unit
def test_commit_retried_while_transaction_is_still_open():
    conn = _CommitConn(
        [sqlite3.OperationalError("database is locked"), None],
        transaction_open_after_failure=True,
    )
    db = _StubDb()

    db._commit_strict(conn, "execute: UPDATE items SET id = 1")

    assert conn.commit_calls == 2, (
        "SQLITE_BUSY keeps the transaction open, so the single retry is "
        "legitimate and must be preserved"
    )
    assert db.monitor.errors == []


@pytest.mark.unit
def test_commit_not_retried_when_driver_transaction_state_is_unknown():
    error = RuntimeError("server closed the connection unexpectedly")
    conn = _OpaqueConn([error, None])
    db = _StubDb()

    with pytest.raises(RuntimeError, match="server closed"):
        db._commit_strict(conn, "execute: UPDATE items SET id = 1")

    assert conn.commit_calls == 1, (
        "without driver transaction state a retry can silently no-op, so it "
        "must not be attempted"
    )
    assert db.monitor.errors == ["RuntimeError"]
