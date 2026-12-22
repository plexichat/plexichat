import os
import threading
import time
import uuid
from typing import Any, Dict, Optional, Protocol

import utils.logger as logger

from ..engines.postgres import PostgresEngine
from ..engines.sqlite import MONITOR_IDLE_RECLAIM_SECONDS
from .types import DbConnection


def _is_pool_exhausted(exc: BaseException, err_str: str) -> bool:
    """Return True when the pool had no connection to hand out.

    Both engines share one pool implementation, which reports exhaustion as
    ``TimeoutError("<Engine> connection pool exhausted: no available
    connections")``. The type check is tried first (it survives message
    rewording) but is gated on the message so an unrelated socket timeout is
    not misclassified; the textual check still covers mocks and any driver
    that only exposes a message.
    """
    if isinstance(exc, TimeoutError) and "pool" in err_str:
        return True
    return "pool" in err_str and ("exhaust" in err_str or "no available" in err_str)


def _wire_pool_wait_observer(pool: Any, monitor: Any) -> None:
    """Route the pool's FIFO wait durations into the existing monitor stats.

    Both engines share ``ConnectionPool``; wiring here keeps ``record_pool_wait``
    (previously defined but never called) fed for either backend.
    """
    observer = getattr(pool, "set_wait_observer", None)
    record = getattr(monitor, "record_pool_wait", None)
    if callable(observer) and callable(record):
        observer(record)


class _DatabaseConnectionProtocol(Protocol):
    engine: Any
    _pool: Any
    _local: Any
    _lock: Any
    config: Dict[str, Any]
    monitor: Any
    _max_idle_time: int
    _max_connection_age_seconds: float
    _enable_validation: bool
    _validation_interval: int
    _validation_query: str
    type: str

    @property
    def transaction_depth(self) -> int: ...

    @transaction_depth.setter
    def transaction_depth(self, value: int) -> None: ...

    @property
    def in_transaction(self) -> bool: ...

    @in_transaction.setter
    def in_transaction(self, value: bool) -> None: ...

    def get_correlation_id(self) -> Optional[str]: ...

    def set_correlation_id(self, correlation_id: str) -> None: ...

    def _generate_correlation_id(self) -> str: ...

    def connect(self) -> Optional[DbConnection]: ...

    def _ensure_pool(self) -> Optional[Any]: ...

    def get_pool_stats(self) -> Dict[str, Any]: ...

    def reap_connections(self) -> int: ...

    def _touch_pool(self, conn: Any, in_transaction: bool = False) -> None: ...

    def _reap_metadata_connection(self, conn: Any, conn_id: int) -> bool: ...

    def _release_conn(self) -> None: ...


class DatabaseConnectionMixin:
    def _release_conn(self: _DatabaseConnectionProtocol) -> None:
        """Return the thread-local SQLite connection to the pool.

        Called after each auto-committed statement (and after a transaction's
        final COMMIT/ROLLBACK) so a checked-out connection is held only for
        the duration of one statement/transaction instead of being hoarded in
        thread-local storage for the thread's lifetime. Hoarding is what
        starves a cores-sized pool: N concurrent threads would permanently
        pin N connections no matter how briefly each actually uses it.

        The next statement transparently re-acquires a connection (usually
        the same one — the pool hands back its most recently returned
        connection), so there is no reconnect cost; only the pool checkout
        bookkeeping runs per statement. No-op for PostgreSQL (its driver
        pools per-connection already) and inside open transactions.
        """
        if self.type != "sqlite":
            return
        if getattr(self, "transaction_depth", 0) > 0 or getattr(
            self, "in_transaction", False
        ):
            return
        conn = getattr(self._local, "connection", None)
        if conn is None:
            return
        # A raw ``BEGIN`` executed through execute() (bypassing the
        # transaction API) leaves an open transaction on the connection; the
        # pool must not hand that connection to another thread.
        if getattr(conn, "in_transaction", False):
            return
        self._local.connection = None
        self._local.last_valid_check = 0
        self._local.last_validation = 0
        # NOTE: ``_local.last_insert_rowid`` is intentionally NOT cleared:
        # it is captured at INSERT time (execution.py) and read afterwards by
        # fetch_last_insert_id() even though the connection was returned.
        try:
            self.engine.close_connection(conn, self._pool, {"close": False})
        except Exception:
            logger.debug("Failed to return connection to pool", exc_info=True)

    def get_pool_stats(self: _DatabaseConnectionProtocol) -> Dict[str, Any]:
        engine_stats = self.engine.get_pool_stats(self._pool)
        return self.monitor.get_pool_stats(engine_stats)

    def _get_conn(
        self: _DatabaseConnectionProtocol, auto_connect: bool = True
    ) -> DbConnection:
        assert self.engine is not None, "Database engine not initialized"
        if self.get_correlation_id() is None:
            self.set_correlation_id(self._generate_correlation_id())

        if hasattr(self._local, "connection") and self._local.connection is not None:
            conn = self._local.connection
            is_valid = True
            conn_id = id(conn)

            now = time.time()
            last_valid_check = getattr(self._local, "last_valid_check", 0)
            fast_path = (now - last_valid_check) < 30.0

            # Cheap health checks run on EVERY access so eviction rules
            # (closed connections, max idle time, max connection age) are
            # honored even inside the 30s validation window.
            if getattr(conn, "closed", 0) != 0:
                logger.debug(f"Connection {conn_id} is closed, reconnecting")
                is_valid = False
            elif not hasattr(conn, "closed"):
                # Python 3.14+ removed the ``.closed`` attribute from
                # sqlite3.Connection; probe with a side-effect-free attribute
                # read that raises ProgrammingError once the connection is
                # closed. The PostgreSQL adapter exposes ``closed`` itself, so
                # only SQLite reaches this branch.
                try:
                    _ = conn.in_transaction
                except Exception:
                    logger.debug(f"Connection {conn_id} is closed, reconnecting")
                    is_valid = False

            metadata = self.monitor.get_connection_metadata(conn_id)
            # Idle/age recycling must never evict a connection this thread is
            # using inside an open transaction: eviction force-closes it,
            # silently discards the uncommitted work, and the remaining
            # statements then run in autocommit on a fresh connection while
            # ``transaction_depth`` still claims a transaction is open. The
            # connection is recycled by the next acquisition after
            # COMMIT/ROLLBACK (or by the pool's idle reclaim) instead.
            _in_open_transaction = bool(
                getattr(self, "transaction_depth", 0) > 0
                or getattr(self, "in_transaction", False)
            )
            if is_valid and not _in_open_transaction:
                try:
                    _in_open_transaction = bool(getattr(conn, "in_transaction", False))
                except Exception:
                    _in_open_transaction = False
            if is_valid and metadata and not _in_open_transaction:
                last_used = metadata.get("last_used", now)
                if self._max_idle_time > 0 and (now - last_used) > self._max_idle_time:
                    logger.warning(
                        f"Connection {conn_id} exceeded max idle time, evicting"
                    )
                    is_valid = False

                elif self._max_connection_age_seconds > 0:
                    created_at = metadata.get("created_at", 0)
                    if (now - created_at) > self._max_connection_age_seconds:
                        logger.warning(
                            f"Connection {conn_id} exceeded max age ({now - created_at:.1f}s), evicting"
                        )
                        is_valid = False

            # Fast path: skip the expensive liveness checks (postgres poll,
            # SELECT 1) for connections touched within the validation window.
            if is_valid and fast_path:
                self._local.last_valid_check = now
                self.monitor.update_connection_last_used(conn_id)
                self._touch_pool(conn, in_transaction=bool(self.in_transaction))
                return conn

            if is_valid and self.type == "postgres":
                if getattr(conn, "closed", 0) != 0:
                    is_valid = False

                # No driver-level ``poll()``: ``broken`` covers the same case
                # the old socket poll probe detected. The pg8000 adapter
                # derives it from the connection's socket state; a PostgreSQL
                # connection whose socket has gone is unusable.
                if is_valid and getattr(conn, "broken", False):
                    logger.debug(f"Connection {conn_id} is broken, reconnecting")
                    is_valid = False

            if is_valid and metadata and self._enable_validation:
                last_val = metadata.get("last_validation", 0)
                if (now - last_val) >= self._validation_interval:
                    try:
                        cursor = conn.cursor()
                        cursor.execute(self._validation_query)
                        cursor.close()
                        metadata["last_validation"] = now
                    except Exception as e:
                        logger.warning(f"Connection {conn_id} failed validation: {e}")
                        is_valid = False

            if is_valid:
                self._local.last_valid_check = now
                self.monitor.update_connection_last_used(conn_id)
                self._touch_pool(conn, in_transaction=bool(self.in_transaction))
                return conn
            else:
                try:
                    self.engine.close_connection(conn, self._pool, {"close": True})
                except Exception as close_error:
                    # The thread-local is discarded below either way; a leak here
                    # is exactly what an operator needs to see.
                    logger.debug(f"stale connection close failed: {close_error}")
                self._local.connection = None
                self._local.last_valid_check = 0
                self._local.last_validation = 0
                if _in_open_transaction:
                    # The connection backing this thread's open transaction is
                    # gone: the idle reaper reclaimed it past its grace window,
                    # the pool was closed, or the socket broke. Reconnecting
                    # below would silently reset ``transaction_depth`` and run
                    # the rest of the "transaction" in autocommit -- committing
                    # part of the work with no error while the final
                    # commit()/rollback() becomes a no-op. Clear the markers and
                    # fail loudly so the caller knows the transaction was lost.
                    self.transaction_depth = 0
                    self.in_transaction = False
                    raise RuntimeError(
                        "database connection for the open transaction was lost; "
                        "the transaction was aborted"
                    )
                logger.warning(
                    f"Thread-local connection {conn_id} invalid, reconnecting"
                )

        if not auto_connect:
            raise ConnectionError("Database not connected. Call connect() first.")

        self.connect()
        return self._local.connection

    def _touch_pool(
        self: _DatabaseConnectionProtocol,
        conn: DbConnection,
        in_transaction: bool = False,
    ) -> None:
        """Refresh the pool's idle tracking for ``conn`` (SQLite pools only).

        Called on every connection acquisition/use so actively-used
        connections are never reclaimed as idle. ``in_transaction`` marks
        connections whose owner is inside a transaction so open transactions
        are never reclaimed mid-flight. Never allowed to break the query path.
        """
        touch = getattr(self._pool, "touch", None)
        if callable(touch):
            try:
                touch(conn, in_transaction)
            except Exception as touch_error:
                logger.debug(f"connection touch hook failed: {touch_error}")

    def _ensure_pool(self: _DatabaseConnectionProtocol) -> Optional[Any]:
        """Return the engine pool, creating it once under ``self._lock``.

        Pool creation opens ``min_connections`` warm connections eagerly, so
        it is serialized. The blocking *acquire* is deliberately left to
        ``connect()`` outside this lock: see the comment there.
        """
        pool = self._pool
        if pool is not None:
            return pool
        with self._lock:
            if self._pool is not None:  # another thread won the race
                return self._pool
            if self.type == "postgres" and isinstance(self.engine, PostgresEngine):
                pool_config = self.config.get("connection_pool", {})
                min_conn = pool_config.get("min_connections", 20)
                self._pool = self.engine.create_pool(
                    min_conn, pool_config.get("max_connections", 300)
                )
            elif self.type == "sqlite":
                pool_config = self.config.get("connection_pool", {})
                min_conn = pool_config.get("min_connections", 2)
                # Cores-sized default: one reader per core plus one for
                # the writer. WAL mode allows many concurrent readers
                # while writes serialize via the busy_timeout pragma, and
                # per-statement checkout/release (_release_conn) means
                # this pool serves any number of request threads.
                default_max = max(2, os.cpu_count() or 4) + 1
                max_conn = pool_config.get("max_connections", default_max)
                self._pool = self.engine.create_pool(min_conn, max_conn)
            else:
                return None
            _wire_pool_wait_observer(self._pool, self.monitor)
            return self._pool

    def connect(self: _DatabaseConnectionProtocol) -> Optional[DbConnection]:
        # This thread's previous handle is thread-local: no other thread can
        # observe it, so discarding it does not need the instance lock.
        if hasattr(self._local, "connection") and self._local.connection:
            try:
                self.engine.close_connection(
                    self._local.connection, self._pool, {"close": True}
                )
            except Exception as close_error:
                logger.debug(f"connection close failed: {close_error}")
            self._local.connection = None

        logger.debug("Acquiring new database connection")

        pool = self._ensure_pool()
        start_time = time.time()
        if self.type == "postgres" and isinstance(self.engine, PostgresEngine):
            pool_config = self.config.get("connection_pool", {})
            connect_timeout = pool_config.get("connect_timeout", 10)
            try:
                conn = self.engine.connect(pool)
            except Exception as e:
                err_str = str(e).lower()
                if _is_pool_exhausted(e, err_str):
                    logger.error("Connection pool exhausted: no available connections")
                elif "timeout" in err_str:
                    logger.error(f"Connection timeout ({connect_timeout}s): {e}")
                else:
                    logger.error(f"Failed to acquire PostgreSQL connection: {e}")
                raise
        elif self.type == "sqlite":
            pool_config = self.config.get("connection_pool", {})
            connect_timeout = pool_config.get("connect_timeout", 10)
            try:
                conn = self.engine.connect(pool)
            except Exception as e:
                err_str = str(e).lower()
                if _is_pool_exhausted(e, err_str):
                    logger.error(
                        "SQLite connection pool exhausted: no available connections"
                    )
                elif "timeout" in err_str:
                    logger.error(f"Connection timeout: {e}")
                else:
                    logger.error(f"Failed to acquire SQLite connection: {e}")
                raise
        else:
            conn = self.engine.connect()

        duration = time.time() - start_time
        self.monitor.record_acquisition(duration)

        acquired_at = time.time()
        # Only this thread can see ``self._local``; the lock here keeps the
        # shared ``_in_transaction`` mirror write serialized as before.
        with self._lock:
            self._local.connection = conn
            self._local.last_valid_check = acquired_at
            self.transaction_depth = 0
            self.in_transaction = False

        conn_id = id(conn)
        self.monitor.add_connection_metadata(
            conn_id,
            {
                "connection": conn,
                "created_at": acquired_at,
                "last_used": acquired_at,
                "thread_id": threading.current_thread().ident,
                "acquired_at": acquired_at,
            },
        )
        self._touch_pool(conn, in_transaction=bool(self.in_transaction))

        logger.debug(
            "Connected to " + ("PostgreSQL" if self.type == "postgres" else "SQLite")
        )

        return conn

    def close_connection(
        self: _DatabaseConnectionProtocol,
        conn: DbConnection,
        pool: Optional[Any] = None,
        params: Optional[Dict] = None,
    ) -> None:
        if self.engine is None:
            return
        self.engine.close_connection(conn, pool, params)

    def close(self: _DatabaseConnectionProtocol, force: bool = False) -> None:
        # NOTE: ``force`` is effectively deprecated — PostgreSQL force-closes
        # on connection age or a failed rollback, and SQLite always releases
        # the thread-local connection now (see the sqlite branch below). It is
        # kept for API compatibility with existing callers.
        conn = None
        if hasattr(self._local, "connection"):
            conn = self._local.connection

        if conn:
            conn_id = id(conn)

            is_closed = False
            if self.type == "postgres":
                is_closed = getattr(conn, "closed", 0) != 0

            rollback_failed = False
            if not is_closed and (
                self.type == "postgres"
                or getattr(self._local, "in_transaction", False)
                or getattr(self._local, "transaction_depth", 0) > 0
            ):
                # PostgreSQL is reset unconditionally before it goes back to
                # the pool: a raw BEGIN run through execute() opens a
                # server-side transaction without setting the Database-layer
                # markers, and the next borrower could inherit (and commit)
                # its uncommitted work. pg8000's rollback() is a no-op when
                # no transaction is open, so the healthy path is free.
                try:
                    conn.rollback()
                except Exception as rollback_error:
                    rollback_failed = True
                    logger.debug(f"connection rollback failed: {rollback_error}")

            if self.type == "sqlite" and not is_closed:
                try:
                    conn.execute("PRAGMA optimize;")
                except Exception:
                    logger.debug(
                        f"PRAGMA optimize failed on connection {conn_id}", exc_info=True
                    )

            if self.type == "postgres":
                # A failed rollback leaves the connection's transaction state
                # unknown, and an already-closed connection is a dead handle
                # (pg8000 tears its socket down on a network/protocol error).
                # Returning either to the pool would let the next borrower
                # inherit the previous borrower's state or a dead socket, and
                # the pool has no liveness check on checkout. Force-close
                # instead.
                force_close = rollback_failed or is_closed
                metadata = self.monitor.get_connection_metadata(conn_id)
                if metadata and self._max_connection_age_seconds > 0:
                    age = time.time() - metadata.get("created_at", 0)
                    if age > self._max_connection_age_seconds:
                        logger.info(
                            f"Closing connection {conn_id} on thread exit (age: {age:.1f}s > {self._max_connection_age_seconds}s)"
                        )
                        force_close = True

                try:
                    self.engine.close_connection(
                        conn, self._pool, {"close": force_close}
                    )
                except Exception as e:
                    logger.error(f"Error returning connection {conn_id} to pool: {e}")
                finally:
                    self.monitor.remove_connection_metadata(conn_id)
                self._local.connection = None
            elif self.type == "sqlite":
                # SQLite: always release the thread-local connection so
                # ``close()`` actually leaves the instance disconnected
                # (state cleared), as callers and tests expect.
                #
                # ``force`` is intentionally IGNORED here: a non-force close
                # previously kept the connection warm in thread-local, which
                # (a) contradicted the ``cleared thread-local connection
                # state`` log emitted at the end of ``close()`` and (b) made
                # tests asserting ``connection is None`` after close fail.
                # ``close_params {"close": True}`` force-closes the sqlite
                # connection (removing it from the pool's accounting) so the
                # next ``connect()``/``_get_conn()`` transparently re-acquires
                # a fresh pooled connection.
                #
                # Production hot path is unaffected: DatabaseMiddleware keeps
                # SQLite connections alive in thread-local across requests and
                # only calls ``close()`` for PostgreSQL. This ``close()`` is
                # hit by explicit/error-path cleanup, migrations CLI, and
                # shutdown, where destroying the connection is correct.
                try:
                    self.engine.close_connection(conn, self._pool, {"close": True})
                except Exception as e:
                    logger.error(f"Error closing SQLite connection {conn_id}: {e}")
                finally:
                    self.monitor.remove_connection_metadata(conn_id)
                self._local.connection = None

        self._local.transaction_depth = 0
        self._local.in_transaction = False
        self._local.correlation_id = None
        # A stale captured rowid must not leak across connections.
        self._local.last_insert_rowid = None

        self.transaction_depth = 0
        self.in_transaction = False

        logger.info("cleared thread-local connection state")

    def start_pool_monitoring(self: _DatabaseConnectionProtocol):
        self.monitor.start_pool_monitoring(self.get_pool_stats, self.reap_connections)

    def _reap_metadata_connection(
        self: _DatabaseConnectionProtocol, conn: Any, conn_id: int
    ) -> bool:
        """Recycle one aged/idle metadata-tracked connection if it is safe.

        Thresholds are the caller's; safety is the pool's. ``reclaim_if_idle``
        atomically refuses connections with a statement in flight or a live
        owner's open transaction — force-closing those (the previous
        ``close_connection(..., {"close": True})`` here) aborted the victim
        thread's transaction mid-flight and closed long-running statements
        underneath them, and was a no-op for idle pooled connections.
        Returns ``True`` only when the connection was actually reclaimed.
        """
        reclaimer = getattr(self._pool, "reclaim_if_idle", None)
        if callable(reclaimer):
            try:
                return bool(reclaimer(conn))
            except Exception as e:
                logger.error(f"Error reaping connection {conn_id}: {e}")
                return False
        # Pools without the atomic reclaim (legacy/mocks): never force-close
        # a connection the driver still reports inside a transaction.
        if getattr(conn, "in_transaction", False):
            return False
        try:
            self.engine.close_connection(conn, self._pool, {"close": True})
            return True
        except Exception as e:
            logger.error(f"Error reaping connection {conn_id}: {e}")
            return False

    def reap_connections(self: _DatabaseConnectionProtocol) -> int:
        if not self._pool:
            return 0

        reaped_count = 0
        current_time = time.time()

        connection_ids = list(self.monitor._connection_metadata.keys())

        for conn_id in connection_ids:
            metadata = self.monitor.get_connection_metadata(conn_id)
            if not metadata or "connection" not in metadata:
                continue

            last_used = metadata.get("last_used", 0)
            idle_time = current_time - last_used
            created_at = metadata.get("created_at", 0)
            age_seconds = current_time - created_at

            is_current_thread_conn = (
                hasattr(self._local, "connection")
                and id(self._local.connection) == conn_id
            )

            # Reap idle connections past the idle threshold.
            if idle_time > self._max_idle_time and not is_current_thread_conn:
                conn = metadata["connection"]
                logger.warning(
                    f"Reaping leaked/idle connection {conn_id} (idle {idle_time:.1f}s)"
                )
                if self._reap_metadata_connection(conn, conn_id):
                    reaped_count += 1
                    self.monitor.remove_connection_metadata(conn_id)
                continue

            # Reap long-lived connections past the max connection age so the
            # monitor does not keep warning about them every tick without ever
            # closing them.
            if (
                self._max_connection_age_seconds > 0
                and age_seconds > self._max_connection_age_seconds
                and not is_current_thread_conn
            ):
                conn = metadata["connection"]
                logger.warning(
                    f"Reaping long-lived connection {conn_id} (age {age_seconds:.1f}s)"
                )
                if self._reap_metadata_connection(conn, conn_id):
                    reaped_count += 1
                    self.monitor.remove_connection_metadata(conn_id)

        # Also reclaim checked-out connections that went idle (thread-local
        # conns never returned by worker threads), so leaked connections cannot
        # permanently starve the pool even between exhaustion events. Active
        # connections are protected: the Database layer refreshes their usage
        # time on every query via ``pool.touch``. The monitor uses a longer
        # window than the exhaustion-time reclaim so the middleware's
        # keep-alive connections on request threads are not churned.
        try:
            pool_reap = getattr(self._pool, "reap_idle", None)
            if callable(pool_reap):
                reaped = pool_reap(MONITOR_IDLE_RECLAIM_SECONDS)
                if isinstance(reaped, int):
                    reaped_count += reaped
        except Exception as reap_error:
            logger.debug(f"idle connection reclaim failed: {reap_error}")

        return reaped_count

    def stop_pool_monitoring(self: _DatabaseConnectionProtocol):
        self.monitor.stop_pool_monitoring()

    def get_correlation_id(self: _DatabaseConnectionProtocol) -> Optional[str]:
        return getattr(self._local, "correlation_id", None)

    def set_correlation_id(self: _DatabaseConnectionProtocol, correlation_id: str):
        self._local.correlation_id = correlation_id

    def _generate_correlation_id(self: _DatabaseConnectionProtocol) -> str:
        return str(uuid.uuid4())
