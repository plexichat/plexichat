"""Nested-transaction savepoint loss when SAVEPOINT creation fails.

``begin_transaction`` used to publish the incremented depth *before*
executing ``SAVEPOINT sp_<depth>``. When that statement failed (an aborted
PostgreSQL transaction, a disk I/O error, a connection lost mid-statement),
the tracked depth claimed a savepoint that never existed. The caller's
rollback then issued ``ROLLBACK TO SAVEPOINT sp_<depth>``, which failed with
"no such savepoint: sp_N" -- masking the original error -- and left the
connection checked out with transaction markers set and no owner left to
clear them.

The depth is now published only after the savepoint exists, so a failed
SAVEPOINT leaves the outer transaction exactly as it was: rollback targets
the real outer transaction and the connection is unwound cleanly.
"""

import sqlite3
from types import SimpleNamespace

import pytest

from src.core.database.core.transactions import DatabaseTransactionMixin


class _SavepointTrackingCursor:
    """Cursor that models SQLite's savepoint stack and can fail SAVEPOINT."""

    def __init__(self, conn):
        self._conn = conn
        self.closed = False

    def execute(self, sql, *args):
        stmt = str(sql).strip()
        upper = stmt.upper()
        self._conn.executed.append(upper)
        if upper == "BEGIN IMMEDIATE":
            self._conn.in_transaction = True
        elif upper.startswith("SAVEPOINT"):
            if self._conn.savepoint_error is not None:
                raise self._conn.savepoint_error
            self._conn.savepoints.append(stmt.split()[-1])
        elif upper.startswith("RELEASE"):
            if self._conn.release_error is not None:
                raise self._conn.release_error
            name = stmt.split()[-1]
            if name in self._conn.savepoints:
                del self._conn.savepoints[self._conn.savepoints.index(name) :]
        elif upper.startswith("ROLLBACK TO"):
            if self._conn.rollback_to_error is not None:
                raise self._conn.rollback_to_error
            name = stmt.split()[-1]
            if name not in self._conn.savepoints:
                raise sqlite3.OperationalError(f"no such savepoint: {name}")
            del self._conn.savepoints[self._conn.savepoints.index(name) + 1 :]
        elif upper == "ROLLBACK":
            if self._conn.rollback_error is not None:
                raise self._conn.rollback_error
            self._conn.in_transaction = False
            self._conn.savepoints.clear()
        elif upper == "COMMIT":
            self._conn.in_transaction = False
            self._conn.savepoints.clear()
        return self

    def close(self):
        self.closed = True

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()


class _SavepointTrackingConn:
    """Minimal DB-API connection with an injectable SAVEPOINT failure."""

    def __init__(
        self,
        savepoint_error=None,
        rollback_error=None,
        release_error=None,
        rollback_to_error=None,
    ):
        self.savepoint_error = savepoint_error
        self.rollback_error = rollback_error
        self.release_error = release_error
        self.rollback_to_error = rollback_to_error
        self.in_transaction = False
        self.savepoints = []
        self.executed = []
        self.cursors = []
        self.rollbacks = 0

    def cursor(self):
        cursor = _SavepointTrackingCursor(self)
        self.cursors.append(cursor)
        return cursor

    def execute(self, sql, *args):
        return self.cursor().execute(sql, *args)

    def rollback(self):
        self.rollbacks += 1
        if self.rollback_error is not None:
            raise self.rollback_error
        self.in_transaction = False
        self.savepoints.clear()

    def commit(self):
        self.in_transaction = False
        self.savepoints.clear()


class _TxHarness(DatabaseTransactionMixin):
    """Exercise the transaction mixin without a driver or thread locals."""

    def __init__(self, conn):
        self.type = "sqlite"
        self.engine = None
        self._pool = object()
        self._local = SimpleNamespace(
            connection=conn, transaction_depth=0, in_transaction=False
        )
        self.release_calls = 0
        self.touch_calls = []

    @property
    def transaction_depth(self):
        return self._local.transaction_depth

    @transaction_depth.setter
    def transaction_depth(self, value):
        self._local.transaction_depth = value

    @property
    def in_transaction(self):
        return self._local.in_transaction

    @in_transaction.setter
    def in_transaction(self, value):
        self._local.in_transaction = value

    def _invalidate_query_cache(self):
        pass

    def _get_conn(self):
        return self._local.connection

    def _touch_pool(self, conn, in_transaction=False):
        self.touch_calls.append(bool(in_transaction))

    def _release_conn(self):
        self.release_calls += 1
        self._local.connection = None


class TestFailedNestedSavepoint:
    def test_failed_savepoint_does_not_publish_depth(self):
        conn = _SavepointTrackingConn(
            savepoint_error=sqlite3.OperationalError("disk I/O error")
        )
        harness = _TxHarness(conn)
        harness.begin_transaction()
        assert harness.transaction_depth == 1

        with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
            harness.begin_transaction()

        # The savepoint was never created, so the tracked depth must still
        # describe the real stack (the outer BEGIN).
        assert harness.transaction_depth == 1
        assert harness.in_transaction is True
        assert conn.savepoints == []
        assert conn.cursors[-1].closed is True

    def test_failed_savepoint_rollback_targets_outer_transaction(self):
        """The caller's rollback must not chase the phantom savepoint.

        With the depth inflated, rollback issued ``ROLLBACK TO SAVEPOINT
        sp_2``, raised "no such savepoint" (masking the original SAVEPOINT
        error) and left depth=2 with the connection still checked out.
        """
        conn = _SavepointTrackingConn(
            savepoint_error=sqlite3.OperationalError("disk I/O error")
        )
        harness = _TxHarness(conn)
        harness.begin_transaction()
        with pytest.raises(sqlite3.OperationalError):
            harness.begin_transaction()

        harness.rollback()  # must issue a plain ROLLBACK, not ROLLBACK TO sp_2

        assert harness.transaction_depth == 0
        assert harness.in_transaction is False
        assert harness.release_calls == 1
        assert harness._local.connection is None
        assert conn.in_transaction is False
        assert "ROLLBACK TO SAVEPOINT SP_2" not in conn.executed

    def test_successful_nested_begin_still_tracks_depth(self):
        conn = _SavepointTrackingConn()
        harness = _TxHarness(conn)
        harness.begin_transaction()
        harness.begin_transaction()

        assert harness.transaction_depth == 2
        assert conn.savepoints == ["sp_2"]

        harness.rollback()
        assert harness.transaction_depth == 1
        # ROLLBACK TO keeps the target savepoint on the stack (SQLite
        # semantics); the outer commit clears it.
        assert conn.savepoints == ["sp_2"]
        harness.commit()
        assert harness.transaction_depth == 0
        assert conn.savepoints == []


class TestFailedSavepointRelease:
    """A failed nested COMMIT must not be masked by its own cleanup."""

    def test_failed_release_preserves_error_and_unwinds(self):
        conn = _SavepointTrackingConn(
            release_error=sqlite3.OperationalError("disk I/O error")
        )
        harness = _TxHarness(conn)
        harness.begin_transaction()
        harness.begin_transaction()

        with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
            harness.commit()

        assert harness.transaction_depth == 0
        assert harness.in_transaction is False
        assert harness.release_calls == 1
        assert harness._local.connection is None
        assert conn.in_transaction is False
        assert conn.savepoints == []

    def test_failed_release_with_failed_abort_keeps_original_error(self):
        conn = _SavepointTrackingConn(
            release_error=sqlite3.OperationalError("disk I/O error"),
            rollback_error=sqlite3.OperationalError("connection lost"),
        )
        harness = _TxHarness(conn)
        harness.begin_transaction()
        harness.begin_transaction()

        # The abort fails too: the RELEASE error is still the one the caller
        # sees (a failing conn.rollback() must not replace it), and the
        # transaction markers/connection are unwound regardless.
        with pytest.raises(sqlite3.OperationalError, match="disk I/O error"):
            harness.commit()

        assert conn.rollbacks == 1
        assert harness.transaction_depth == 0
        assert harness.in_transaction is False
        assert harness.release_calls == 1
        assert harness._local.connection is None


class TestSavepointGoneFallback:
    """ROLLBACK TO a vanished savepoint must unwind even if ROLLBACK fails."""

    def test_failed_fallback_abort_still_unwinds_and_releases(self):
        conn = _SavepointTrackingConn(
            rollback_error=sqlite3.OperationalError("connection lost"),
            rollback_to_error=sqlite3.OperationalError(
                "cannot rollback - no transaction is active"
            ),
        )
        harness = _TxHarness(conn)
        harness.begin_transaction()
        harness.begin_transaction()

        harness.rollback()  # best-effort cleanup must not raise

        assert conn.rollbacks == 1
        assert harness.transaction_depth == 0
        assert harness.in_transaction is False
        assert harness.release_calls == 1
        assert harness._local.connection is None

    def test_fallback_abort_releases_connection(self):
        conn = _SavepointTrackingConn(
            rollback_to_error=sqlite3.OperationalError(
                "cannot rollback - no transaction is active"
            ),
        )
        harness = _TxHarness(conn)
        harness.begin_transaction()
        harness.begin_transaction()

        harness.rollback()

        assert conn.rollbacks == 1
        assert harness.transaction_depth == 0
        assert harness.in_transaction is False
        assert harness.release_calls == 1
        assert conn.in_transaction is False
