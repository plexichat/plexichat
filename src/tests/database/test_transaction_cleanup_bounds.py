"""Regression tests for transaction-cleanup leaks and pool bounds.

Under high concurrency a worker that hits a COMMIT/ROLLBACK error must not keep
its pooled connection checked out and flagged ``in_transaction``. Two such
failures per worker were enough to pin a cores-sized SQLite pool and make every
other request thread block until the acquisition timeout. The outermost
commit/rollback paths now unwind markers and return (or discard) the connection
on *every* exit path.

The harness tests exercise ``DatabaseTransactionMixin`` directly with a fake
connection so each error path is deterministic; the integration test mirrors
the real single-connection-pool leak that motivated the fix.
"""

import sqlite3
import threading
import time
from types import SimpleNamespace

import pytest

import utils.config as config
import src.core.database.engines.pool as pool_module
from src.core.database.core import Database
from src.core.database.core.connection import DatabaseConnectionMixin
from src.core.database.core.transactions import DatabaseTransactionMixin
from src.core.database.engines.pool import MAX_POOL_SIZE, ConnectionPool
from src.core.security.hardening import HardeningViolation


class _FakeConn:
    """Minimal DB-API connection with injectable COMMIT/ROLLBACK failures."""

    def __init__(self, commit_error=None, rollback_error=None):
        self.commit_error = commit_error
        self.rollback_error = rollback_error
        self.in_transaction = False
        self.executed = []
        self.rollbacks = 0
        self.closed = False

    def execute(self, sql, *args, **kwargs):
        statement = str(sql).strip().upper()
        self.executed.append(statement)
        if statement in ("BEGIN", "BEGIN IMMEDIATE"):
            self.in_transaction = True
        elif statement == "COMMIT":
            if self.commit_error is not None:
                raise self.commit_error
            self.in_transaction = False
        elif statement == "ROLLBACK":
            if self.rollback_error is not None:
                raise self.rollback_error
            self.in_transaction = False
        return self

    def commit(self):
        if self.commit_error is not None:
            raise self.commit_error
        self.in_transaction = False

    def rollback(self):
        self.rollbacks += 1
        if self.rollback_error is not None:
            raise self.rollback_error
        self.in_transaction = False

    def cursor(self):
        return self

    def close(self):
        self.closed = True


class _FakeEngine:
    def __init__(self):
        self.force_closed = []

    def close_connection(self, conn, pool, params):
        if params and params.get("close"):
            self.force_closed.append(conn)


class _TxHarness(DatabaseTransactionMixin):
    """Exercise the transaction mixin without a real driver or thread locals."""

    def __init__(self, conn, engine=None):
        self.type = "sqlite"
        self.engine = engine
        self._pool = object()
        self._local = SimpleNamespace(
            connection=conn,
            transaction_depth=0,
            in_transaction=False,
        )
        self.touch_calls = []
        self.release_calls = 0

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


class TestOutermostCommitCleanup:
    def test_no_transaction_commit_releases_connection(self):
        conn = _FakeConn(
            commit_error=sqlite3.OperationalError(
                "cannot commit - no transaction is active"
            )
        )
        harness = _TxHarness(conn)
        harness.begin_transaction()
        conn.in_transaction = False  # transaction ended behind the DB layer

        harness.commit()  # terminal "no transaction" case is swallowed

        assert harness.transaction_depth == 0
        assert harness.in_transaction is False
        assert harness._local.connection is None
        assert harness.release_calls == 1
        assert harness.touch_calls[-1] is False

    def test_unexpected_commit_error_cleans_up_and_reraises(self):
        conn = _FakeConn(commit_error=RuntimeError("boom"))
        harness = _TxHarness(conn)
        harness.begin_transaction()

        with pytest.raises(RuntimeError, match="boom"):
            harness.commit()

        assert harness.transaction_depth == 0
        assert harness.in_transaction is False
        assert harness._local.connection is None
        assert harness.release_calls == 1
        assert conn.rollbacks == 1  # open transaction was aborted first
        assert conn.in_transaction is False
        assert harness.touch_calls[-1] is False

    def test_failed_abort_discards_connection_instead_of_pooling_it(self):
        conn = _FakeConn(
            commit_error=RuntimeError("boom"),
            rollback_error=RuntimeError("rollback boom"),
        )
        engine = _FakeEngine()
        harness = _TxHarness(conn, engine=engine)
        harness.begin_transaction()

        with pytest.raises(RuntimeError, match="boom"):
            harness.commit()

        # The transaction could not be aborted, so the indeterminate connection
        # is force-closed and removed from pool accounting, not returned clean.
        assert engine.force_closed == [conn]
        assert harness._local.connection is None
        assert harness.release_calls == 1
        assert harness.transaction_depth == 0


class TestOutermostRollbackCleanup:
    def test_no_transaction_rollback_releases_connection(self):
        conn = _FakeConn(
            rollback_error=sqlite3.OperationalError(
                "cannot rollback - no transaction is active"
            )
        )
        harness = _TxHarness(conn)
        harness.begin_transaction()
        conn.in_transaction = False

        harness.rollback()  # terminal "no transaction" case is swallowed

        assert harness.transaction_depth == 0
        assert harness.in_transaction is False
        assert harness._local.connection is None
        assert harness.release_calls == 1

    def test_failed_rollback_cleans_up_and_reraises(self):
        conn = _FakeConn(rollback_error=RuntimeError("rb boom"))
        harness = _TxHarness(conn)
        harness.begin_transaction()

        with pytest.raises(RuntimeError, match="rb boom"):
            harness.rollback()

        assert harness.transaction_depth == 0
        assert harness.in_transaction is False
        assert harness._local.connection is None
        assert harness.release_calls == 1
        assert harness.touch_calls[-1] is False


class TestBounds:
    def test_pool_rejects_unbounded_max_size(self):
        # A hostile/mis-typed max must be refused at construction rather than
        # opening an unbounded number of sockets on the first request.
        with pytest.raises(HardeningViolation):
            ConnectionPool(
                create_conn=lambda: _FakeConn(),
                min_size=0,
                max_size=10**9,
            )

    def test_pool_accepts_size_at_the_documented_ceiling(self):
        pool = ConnectionPool(
            create_conn=lambda: _FakeConn(),
            min_size=0,
            max_size=MAX_POOL_SIZE,
        )
        try:
            assert pool.get_stats()["max_connections"] == MAX_POOL_SIZE
        finally:
            pool.close()


class _ExitHarness:
    """Duck-typed ``self`` for ``Database.__exit__`` without a live database."""

    def __init__(self, commit_error=None, rollback_error=None):
        self.commit_error = commit_error
        self.rollback_error = rollback_error
        self.committed = 0
        self.rolled_back = 0
        self.closed = 0

    def commit(self):
        self.committed += 1
        if self.commit_error is not None:
            raise self.commit_error

    def rollback(self):
        self.rolled_back += 1
        if self.rollback_error is not None:
            raise self.rollback_error

    def close(self):
        self.closed += 1


class TestContextManagerExit:
    """``Database.__exit__`` must close and must not mask the body error."""

    def test_exit_after_success_commits_and_closes(self):
        harness = _ExitHarness()

        assert Database.__exit__(harness, None, None, None) is False

        assert harness.committed == 1
        assert harness.rolled_back == 0
        assert harness.closed == 1

    def test_exit_rollback_failure_does_not_mask_body_error(self):
        harness = _ExitHarness(rollback_error=RuntimeError("rollback boom"))

        # A failing cleanup rollback must not replace the body exception: the
        # with-statement re-raises the body error after __exit__ returns False.
        result = Database.__exit__(harness, ValueError, ValueError("body boom"), None)

        assert result is False
        assert harness.rolled_back == 1
        assert harness.closed == 1

    def test_exit_commit_failure_still_closes(self):
        harness = _ExitHarness(commit_error=RuntimeError("commit boom"))

        with pytest.raises(RuntimeError, match="commit boom"):
            Database.__exit__(harness, None, None, None)

        assert harness.closed == 1


class TestRealDatabaseCleanup:
    def test_failed_commit_releases_single_connection_pool(self, tmp_path):
        """A real single-connection pool must not be pinned by a commit error."""
        Database.reset()
        config.setup(
            config_path=str(tmp_path / "config.yaml"),
            default_config={
                "database": {
                    "type": "sqlite",
                    "path": str(tmp_path / "cleanup.db"),
                    "connection_pool": {
                        "min_connections": 1,
                        "max_connections": 1,
                        "cache_size_kb": -1024,
                        "mmap_size": 1048576,
                        "journal_size_limit": 1048576,
                        "idle_reclaim_seconds": 99999,
                    },
                }
            },
        )
        Database.reset()
        db = Database()
        try:
            db.begin_transaction()
            assert db.connection is not None
            # End the transaction behind the DB layer so COMMIT fails with the
            # terminal "no transaction is active" error.
            db.connection.execute("ROLLBACK")
            db.commit()

            assert db.connection is None
            assert db.transaction_depth == 0
            assert db.in_transaction is False
            acquired = db._pool.get_connection(timeout=0.1)
            assert acquired is not None
            db._pool.return_connection(acquired)
        finally:
            try:
                db.rollback()
            except Exception:
                pass
            db.close()
            Database.reset()

    def test_lost_transaction_connection_fails_loudly_not_autocommit(
        self, tmp_path, monkeypatch
    ):
        """A transaction whose pooled connection is reclaimed must not silently
        continue in autocommit.

        The idle reaper may reclaim a checked-out connection once a live
        owner's transaction has been idle past
        ``IN_TRANSACTION_ALIVE_GRACE_SECONDS`` (the documented last-resort
        window). The owner's next statement used to transparently reconnect:
        ``connect()`` reset ``transaction_depth`` to 0, so the rest of the
        "transaction" ran in autocommit - committing partial work with no
        error - and the final ``commit()`` was a silent no-op.
        """
        Database.reset()
        config.setup(
            config_path=str(tmp_path / "config.yaml"),
            default_config={
                "database": {
                    "type": "sqlite",
                    "path": str(tmp_path / "lost.db"),
                    "connection_pool": {
                        "min_connections": 1,
                        "max_connections": 1,
                        "idle_reclaim_seconds": 0.05,
                        "connect_timeout": 2,
                    },
                }
            },
        )
        Database.reset()
        monkeypatch.setattr(pool_module, "IN_TRANSACTION_ALIVE_GRACE_SECONDS", 0.05)
        db = Database()
        db.connect()
        db.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
        in_transaction = threading.Event()
        resume = threading.Event()
        outcome = {}

        def worker():
            db.begin_transaction()
            db.execute("INSERT INTO t (v) VALUES ('x')")
            in_transaction.set()
            resume.wait(5)
            try:
                db.execute("INSERT INTO t (v) VALUES ('y')")
                db.commit()
                outcome["result"] = "ok"
            except RuntimeError as exc:
                outcome["result"] = str(exc)
            except BaseException as exc:  # pragma: no cover - asserted below
                outcome["result"] = f"{type(exc).__name__}: {exc}"

        thread = threading.Thread(target=worker, daemon=True)
        try:
            thread.start()
            assert in_transaction.wait(5)
            time.sleep(0.15)  # idle past both the reclaim threshold and grace
            assert db._pool.reap_idle() == 1
            resume.set()
            thread.join(5)
            assert not thread.is_alive()
            # Loud abort, not a successful-looking partial autocommit.
            assert outcome["result"] != "ok", outcome
            assert "transaction" in outcome["result"].lower(), outcome
            assert db.transaction_depth == 0
            assert db.in_transaction is False
            rows = [row["v"] for row in db.fetch_all("SELECT v FROM t ORDER BY id")]
            assert rows == []  # 'x' rolled back; 'y' was never committed
        finally:
            resume.set()
            thread.join(5)
            db.close()
            Database.reset()


class _CloseFakeConn:
    """PostgreSQL-shaped connection whose rollback can fail on demand."""

    def __init__(self, in_transaction=False, rollback_error=None):
        self.closed = False
        self.in_transaction = in_transaction
        self.rollback_error = rollback_error
        self.rollbacks = 0

    def rollback(self):
        self.rollbacks += 1
        if self.rollback_error is not None:
            raise self.rollback_error
        self.in_transaction = False

    def execute(self, sql, *args, **kwargs):
        return self


class _CloseFakeEngine:
    def __init__(self):
        self.returned = []

    def close_connection(self, conn, pool, params):
        self.returned.append((conn, dict(params or {})))


class _CloseMonitor:
    def __init__(self):
        self.removed = []

    def get_connection_metadata(self, conn_id):
        return {"created_at": time.time()}

    def remove_connection_metadata(self, conn_id):
        self.removed.append(conn_id)


class _CloseHarness(DatabaseConnectionMixin):
    """Exercise ``close()`` without a PostgreSQL server or thread locals."""

    type = "postgres"

    def __init__(self, conn):
        self._local = SimpleNamespace(
            connection=conn,
            in_transaction=False,
            transaction_depth=0,
            correlation_id=None,
            last_insert_rowid=None,
        )
        self.engine = _CloseFakeEngine()
        self._pool = object()
        self.monitor = _CloseMonitor()
        self._max_connection_age_seconds = 0
        self._max_idle_time = 0
        self._enable_validation = False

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


class TestCloseNeverPoolsDirtyConnection:
    """``close()`` must never hand a still-open transaction to the pool."""

    def test_failed_rollback_force_closes_instead_of_returning_to_pool(self):
        conn = _CloseFakeConn(
            in_transaction=True, rollback_error=RuntimeError("rollback boom")
        )
        db = _CloseHarness(conn)
        db._local.in_transaction = True
        db._local.transaction_depth = 1

        db.close()

        # The transaction state is unknown after a failed rollback, so the
        # connection is discarded rather than pooled for the next borrower.
        assert db.engine.returned == [(conn, {"close": True})]
        assert conn.in_transaction is True
        assert db._local.connection is None

    def test_close_resets_raw_begin_transaction_without_layer_markers(self):
        # A raw BEGIN through execute() opens a server-side transaction but
        # leaves transaction_depth/in_transaction at 0.
        conn = _CloseFakeConn(in_transaction=True)
        db = _CloseHarness(conn)

        db.close()

        assert conn.rollbacks == 1
        assert conn.in_transaction is False
        assert db.engine.returned == [(conn, {"close": False})]

    def test_already_closed_connection_is_discarded_not_pooled(self):
        # pg8000 tears its socket down on a network/protocol error, so the
        # connection can be closed while still in thread-local storage. The
        # pool has no liveness check on checkout: pooling the dead handle
        # hands the next borrower a connection whose first statement fails.
        conn = _CloseFakeConn()
        conn.closed = True
        db = _CloseHarness(conn)

        db.close()

        assert conn.rollbacks == 0
        assert db.engine.returned == [(conn, {"close": True})]
        assert db._local.connection is None
