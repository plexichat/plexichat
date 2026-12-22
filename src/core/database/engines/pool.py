"""Driver-agnostic connection pool shared by the SQLite and PostgreSQL engines.

Extracted from the original ``SqlitePool`` so the PostgreSQL engine (pg8000)
reuses one proven implementation instead of carrying a second copy of the same
idle/transaction/in-flight reclaim logic. The pool only ever calls
``create_conn()`` and ``conn.close()``, so it works with any DB-API driver.
"""

import threading
import time
from collections import deque
from typing import Any, Callable, Dict, List, Optional, Tuple

from src.core.security.hardening import bounded_int

#: Hard ceiling on connections a single pool may hold. ``min_size`` connections
#: are created synchronously in ``__init__``, so an unbounded config value here
#: is a startup-time resource-exhaustion primitive, not a harmless typo.
MAX_POOL_SIZE = 10_000

# The periodic monitor reclaims idle checked-out connections on a longer
# window than the exhaustion-time reclaim, so the middleware's per-request-
# thread keep-alive connections are not churned on every monitor tick.
MONITOR_IDLE_RECLAIM_SECONDS = 60.0
# A checked-out connection inside a transaction is only treated as "live"
# (and therefore protected from reclaim) while it has been idle for less than
# this window. Beyond it the owner is presumed gone — even if its thread ident
# was recycled to a new thread — so the abandoned transaction's locks and pool
# capacity are reclaimed instead of leaking forever. No real SQLite/PostgreSQL
# transaction pauses between statements for this long.
IN_TRANSACTION_ALIVE_GRACE_SECONDS = 60.0
MAX_ACQUIRE_TIMEOUT_SECONDS = 300.0


def _bounded_acquire_timeout(timeout) -> float:
    """Clamp a configured pool acquisition timeout to a sane range.

    An unbounded value parks a request thread forever when the pool is
    exhausted; a negative one makes every acquisition fail immediately.
    """
    try:
        return min(max(float(timeout), 0.0), MAX_ACQUIRE_TIMEOUT_SECONDS)
    except (TypeError, ValueError):
        return 30.0


class PoolExhaustedError(TimeoutError):
    """No pooled connection became available before the acquire deadline.

    Subclasses the builtin ``TimeoutError`` so every existing caller that
    catches a timeout (and the connection layer's exhaustion classifier)
    keeps working unchanged. The distinct type exists so the API layer can
    map this transient, retryable condition to a 503 instead of treating it
    like any other unhandled exception (500): the request never ran, and a
    later attempt can succeed once a connection is returned.
    """


class ConnectionPool:
    """Thread-safe pool for DB-API connections.

    Beyond the classic idle/active accounting, every checked-out connection is
    tracked with its last-usage time (refreshed by ``touch`` from the Database
    layer on every query) and its owning thread. This lets the pool reclaim
    connections that were checked out into thread-local storage and never
    returned — e.g. by an AnyIO ``run_in_threadpool`` worker that ran a single
    query — instead of letting them permanently starve the pool.

    ``label`` names the engine in the exhaustion message (``"SQLite"`` /
    ``"PostgreSQL"``) so operators can tell which pool is saturated.
    """

    def __init__(
        self,
        create_conn,
        min_size: int,
        max_size: int,
        idle_reclaim_seconds: float = 5.0,
        label: str = "database",
    ):
        # ``min_size`` connections are opened in the loop below before the
        # constructor returns. Bound both sizes and keep them ordered so a
        # mis-set (or hostile) config cannot allocate an unbounded number of
        # sockets/databases on the first request, nor spin forever waiting for
        # a pool whose max is below its min.
        min_size = bounded_int(min_size, "min_size", minimum=0, maximum=MAX_POOL_SIZE)
        max_size = bounded_int(max_size, "max_size", minimum=1, maximum=MAX_POOL_SIZE)
        if min_size > max_size:
            raise ValueError("min_size cannot exceed max_size")

        self._create_conn = create_conn
        self._min_size = min_size
        self._max_size = max_size
        self._label = label
        # Checked-out connections idle longer than this are reclaimed when the
        # pool is exhausted (or on a periodic reap) instead of blocking callers
        # for the full connect timeout.
        self._idle_reclaim_seconds = idle_reclaim_seconds
        self._lock = threading.Lock()
        self._condition = threading.Condition(self._lock)
        self._available: List[Any] = []
        self._in_use: set = set()
        self._by_id: Dict[int, Any] = {}
        # id(conn) -> (monotonic last-usage, owner thread ident,
        # in-transaction flag, cursor-in-flight flag)
        self._checked_out: Dict[int, Tuple[float, Optional[int], bool, bool]] = {}
        # id(conn) -> set of live cursor leases (opaque tokens). A SELECT's
        # result set stays open after execute() returns, and rows may be
        # fetched much later; while a lease is live the connection must not
        # be reaped and handed to another thread, or the reader's next fetch
        # dies with "Cannot operate on a closed database".
        self._cursor_leases: Dict[int, set] = {}
        # Lease releases coming from cursor finalizers cannot take the pool
        # lock (the collecting thread may already hold it), so they are
        # queued here lock-free and drained by the next pool operation.
        self._pending_lease_releases: "deque[Tuple[int, Any]]" = deque()
        self._total_created = 0
        self._closed = False

        # FIFO queue of waiters. ``Condition.notify()`` wakes an arbitrary
        # waiter, which under sustained contention lets later arrivals bypass
        # threads that have been parked longer (and can starve them). Only the
        # head of this queue may consume a newly returned connection.
        self._wait_queue: "deque[Any]" = deque()

        # Instrumented wait cost: every caller that had to queue records how
        # long it blocked, with an optional observer wired to the monitor.
        self._wait_count = 0
        self._wait_total = 0.0
        self._wait_max = 0.0
        self._on_wait: Optional[Callable[[float], None]] = None

        # Warm connections are opened eagerly, so a failure part-way through
        # must not leak the handles already opened: the half-built pool is
        # never returned, and its sockets would otherwise stay checked out
        # against the database (each worker process builds its own pool, so a
        # fleet-wide connection limit turns one failure into N leaked pools).
        created: List[Any] = []
        try:
            for _ in range(min_size):
                conn = self._create_conn()
                created.append(conn)
                self._available.append(conn)
                self._total_created += 1
        except BaseException:
            self._available.clear()
            self._total_created = 0
            for conn in created:
                try:
                    conn.close()
                except Exception as close_error:
                    import utils.logger as logger

                    logger.debug(
                        f"pool: warm connection cleanup close failed: {close_error}"
                    )
            raise

    def set_wait_observer(self, callback: Optional[Callable[[float], None]]) -> None:
        """Set the sink for observed FIFO wait durations (in seconds).

        Metrics are a side channel: a failing observer must never abort a
        connection acquisition, so the callback is invoked defensively.
        """
        with self._condition:
            self._on_wait = callback

    def _record_wait(self, duration: float) -> None:
        """Record one completed wait. Caller holds ``self._condition``."""
        self._wait_count += 1
        self._wait_total += duration
        self._wait_max = max(self._wait_max, duration)
        observer = self._on_wait
        if observer is not None:
            try:
                observer(duration)
            except Exception:
                # A broken metrics sink must not break pool acquisitions.
                pass

    def get_connection(self, timeout: float = 30.0) -> Any:
        deadline = time.monotonic() + _bounded_acquire_timeout(timeout)
        with self._condition:
            self._drain_pending_leases_unlocked()
            if self._closed:
                raise RuntimeError(f"{self._label} connection pool is closed")
            if not self._available and self._total_created >= self._max_size:
                # Exhausted: before blocking for the connect timeout, reclaim
                # checked-out connections that have gone idle (the thread-local
                # leak case) so capacity is restored promptly.
                self._reap_idle_unlocked()

            token: Any = None
            wait_started: Optional[float] = None
            create_slot = False
            conn: Any = None
            try:
                while True:
                    if self._closed:
                        # close() woke us: fail instead of resurrecting a
                        # pool the operator believes is drained (close()
                        # zeroed the counters, so capacity checks alone
                        # would happily create fresh connections).
                        raise RuntimeError(f"{self._label} connection pool is closed")
                    has_capacity = (
                        bool(self._available) or self._total_created < self._max_size
                    )
                    # A caller that has not parked yet (``token is None``) is
                    # only the head when nobody is queued. It usually arrives
                    # when a connection just became available, but treating
                    # that as "head" lets it steal the connection from older
                    # parked waiters -- exactly the starvation the FIFO queue
                    # exists to prevent (a busy thread doing back-to-back
                    # statements keeps re-taking its own returned connection
                    # while others wait). If it cannot proceed it registers
                    # before waiting, so every parked waiter holds a slot and
                    # later arrivals queue behind it.
                    is_head = not self._wait_queue or self._wait_queue[0] is token
                    if has_capacity and is_head:
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise PoolExhaustedError(
                            f"{self._label} connection pool exhausted: "
                            "no available connections"
                        )
                    if token is None:
                        # Join the FIFO queue at the moment we actually park.
                        # A caller that arrived while a connection was
                        # available but had to wait behind older waiters used
                        # to stay invisible to the queue; a later arrival
                        # could then register and jump ahead of it, starving
                        # it under sustained fan-out. Registering here also
                        # closes the window between the capacity check and
                        # the first wait(), which we hold the lock across.
                        token = object()
                        self._wait_queue.append(token)
                        wait_started = time.monotonic()
                        continue
                    # Park in bounded slices while the pool is exhausted. The
                    # exhaustion-time reap above runs only once, on entry: a
                    # waiter that arrives while a leaked connection is still
                    # "fresh" used to sleep until its acquire timeout even
                    # though that connection became reclaimable a moment
                    # later -- under sustained fan-out every leaked slot
                    # turned into a burst of spurious TimeoutErrors. Waking at
                    # the reclaim threshold (the earliest moment any parked
                    # connection can become eligible) and re-running the reap
                    # closes that gap without polling faster than the policy
                    # can act.
                    wait_for = remaining
                    if not self._available and self._total_created >= self._max_size:
                        wait_for = min(remaining, max(0.05, self._idle_reclaim_seconds))
                    self._condition.wait(wait_for)
                    if not self._available and self._total_created >= self._max_size:
                        self._reap_idle_unlocked()

                if self._available:
                    conn = self._available.pop()
                else:
                    # Reserve the slot while the lock is held, but open the
                    # connection OUTSIDE it: ``_create_conn`` can block for a
                    # full connect timeout, and holding the pool lock across
                    # it stalls every ``return_connection``/``close``/reap in
                    # other threads (measured: a 0.5s connect delayed a
                    # return_connection by ~500ms). The reservation keeps
                    # ``_total_created`` accurate so concurrent callers still
                    # cannot over-create past ``_max_size``.
                    self._total_created += 1
                    create_slot = True

                # A newly created connection may leave free slots for the
                # waiters still queued behind this one; let them re-check.
                if self._wait_queue and self._total_created < self._max_size:
                    self._condition.notify_all()
            finally:
                if token is not None:
                    try:
                        self._wait_queue.remove(token)
                    except ValueError:  # already removed (defensive)
                        pass
                    if wait_started is not None:
                        self._record_wait(time.monotonic() - wait_started)
                    # Hand the turn to the next waiter in FIFO order.
                    self._condition.notify_all()

            if not create_slot:
                self._register_unlocked(conn)
                return conn
        # The reserved connection must be opened with the lock released: a
        # slow connect would otherwise block every return_connection().
        return self._open_reserved_connection()

    def _register_unlocked(self, conn: Any) -> None:
        """Track ``conn`` as checked out. Caller holds ``self._condition``."""
        conn_id = id(conn)
        self._in_use.add(conn_id)
        self._by_id[conn_id] = conn
        self._checked_out[conn_id] = (
            time.monotonic(),
            threading.current_thread().ident,
            False,
            False,
        )

    def _open_reserved_connection(self) -> Any:
        """Open and register the connection for a reserved slot.

        Runs outside the pool lock (``get_connection`` reserved the slot in
        ``_total_created`` and released it before calling here) so a slow
        database connect cannot block ``return_connection``/``close``/reap in
        other threads. The reservation keeps the capacity accounting exact,
        so concurrent callers still cannot exceed ``max_size``. On failure
        the reservation is released; if the pool was closed while connecting,
        the fresh handle is closed instead of resurrecting the drained pool.
        """
        try:
            conn = self._create_conn()
        except BaseException:
            with self._condition:
                if not self._closed:
                    # close() already zeroed the counters if it ran.
                    self._total_created -= 1
                    self._condition.notify_all()
            raise
        with self._condition:
            if not self._closed:
                self._register_unlocked(conn)
                return conn
        # close() drained the pool while we were connecting: drop the handle
        # instead of resurrecting a pool the operator believes is closed.
        try:
            conn.close()
        except Exception as close_error:
            import utils.logger as logger

            logger.debug(
                f"pool: connection close after pool close failed: {close_error}"
            )
        raise RuntimeError(f"{self._label} connection pool is closed")

    def touch(self, conn: Any, in_transaction: bool = False) -> None:
        """Record that ``conn`` was just used (called per query by the DB layer).

        Keeps actively-used connections from being reclaimed as idle.
        ``in_transaction`` marks a connection whose owner is inside a
        transaction, so an alive owner's open transaction is never reclaimed
        mid-flight (that would abort it).
        """
        conn_id = id(conn)
        with self._condition:
            usage = self._checked_out.get(conn_id)
            if usage is not None:
                self._checked_out[conn_id] = (
                    time.monotonic(),
                    usage[1],
                    bool(in_transaction),
                    usage[3],
                )

    def mark_in_flight(self, conn: Any, in_flight: bool = True) -> None:
        """Mark ``conn`` as having a cursor mid-statement.

        While the flag is set the idle reaper NEVER closes the connection,
        so a long-running statement (> ``idle_reclaim_seconds``) cannot be
        closed underneath its executing thread. The Database layer sets this
        for the duration of every cursor.execute() call.
        """
        conn_id = id(conn)
        with self._condition:
            usage = self._checked_out.get(conn_id)
            if usage is not None:
                self._checked_out[conn_id] = (
                    usage[0],
                    usage[1],
                    usage[2],
                    bool(in_flight),
                )

    def mark_cursor_open(self, conn: Any) -> Optional[object]:
        """Register an open cursor/result set on ``conn``.

        Returns an opaque lease token for :meth:`mark_cursor_closed`, or
        ``None`` when ``conn`` is not tracked (already reclaimed/returned).

        ``mark_in_flight`` only covers ``cursor.execute()`` itself; a SELECT's
        result set stays open afterwards and rows may be fetched much later.
        While a lease is live the idle reaper never closes the connection, so
        the reader can never lose its result set to a sibling request.
        """
        conn_id = id(conn)
        with self._condition:
            if conn_id not in self._checked_out:
                return None
            token = object()
            self._cursor_leases.setdefault(conn_id, set()).add(token)
            return token

    def mark_cursor_closed(self, conn: Any, token: Any) -> None:
        """Release one cursor lease taken by :meth:`mark_cursor_open`."""
        conn_id = id(conn)
        with self._condition:
            self._drop_lease_unlocked(conn_id, token)
            self._condition.notify_all()

    def defer_cursor_closed(self, conn: Any, token: Any) -> None:
        """Lock-free lease release for cursor finalizers.

        Called from ``__del__``, where blocking on the pool lock could
        deadlock (the collecting thread may already hold it). The next pool
        operation drains the queue under the lock.
        """
        self._pending_lease_releases.append((id(conn), token))

    def _drop_lease_unlocked(self, conn_id: int, token: Any) -> None:
        """Forget one lease. Caller holds ``self._condition``."""
        leases = self._cursor_leases.get(conn_id)
        if not leases:
            return
        leases.discard(token)
        if not leases:
            self._cursor_leases.pop(conn_id, None)

    def _drain_pending_leases_unlocked(self) -> None:
        """Apply queued finalizer releases. Caller holds ``self._condition``."""
        while self._pending_lease_releases:
            conn_id, token = self._pending_lease_releases.popleft()
            self._drop_lease_unlocked(conn_id, token)

    def _reap_idle_unlocked(self, max_idle_seconds: Optional[float] = None) -> int:
        """Close checked-out connections idle past the reclaim threshold.

        Caller must hold ``self._condition``. The current thread's own
        connection is never reclaimed, and an owner thread whose connection
        was reclaimed transparently reconnects on its next use (``_get_conn``
        detects the closed connection and rebuilds it).

        A connection whose owner is mid-query (cursor in flight, marked via
        ``mark_in_flight``) is NEVER reclaimed regardless of idle time: the
        executing thread would observe a sudden "connection is closed" failure
        and non-idempotent statements (INSERT) could not be safely retried.

        Connections inside an open transaction whose owner thread is still
        alive are NEVER reclaimed (reclaiming would abort the transaction).
        An abandoned transaction whose owner thread has exited is reclaimed so
        its locks and pool capacity are released.

        A connection with an open cursor/result set (leased via
        ``mark_cursor_open``) is likewise NEVER reclaimed while its owner
        thread is alive: the reader may still fetch rows from it.
        """
        self._drain_pending_leases_unlocked()
        threshold = (
            self._idle_reclaim_seconds if max_idle_seconds is None else max_idle_seconds
        )
        now = time.monotonic()
        current_ident = threading.current_thread().ident
        reaped = 0
        for conn_id, (last_used, owner_ident, in_transaction, in_flight) in list(
            self._checked_out.items()
        ):
            if in_flight:
                # Statement currently executing on this connection.
                continue
            if owner_ident == current_ident:
                continue
            if now - last_used < threshold:
                continue
            if self._cursor_leases.get(conn_id) and self._thread_alive(owner_ident):
                # An open cursor/result set: the owner may still fetch rows,
                # so closing the connection would break its reader. Only a
                # dead owner's abandoned result set is reclaimed.
                continue
            if in_transaction and self._thread_alive(owner_ident):
                # Protect a live owner's open transaction, but only within a
                # generous grace window (see IN_TRANSACTION_ALIVE_GRACE_SECONDS).
                if now - last_used < IN_TRANSACTION_ALIVE_GRACE_SECONDS:
                    continue
            # Pop the trackers together so a missing ``_by_id`` entry (should
            # never happen) cannot leave a zombie entry retried forever.
            conn = self._by_id.pop(conn_id, None)
            self._checked_out.pop(conn_id, None)
            self._cursor_leases.pop(conn_id, None)
            if conn is None:
                continue
            self._in_use.discard(conn_id)
            try:
                conn.close()
            except Exception as close_error:
                # The connection is leaving the pool either way; report the leak
                # source rather than hiding it.
                import utils.logger as logger

                logger.debug(f"pool: reaped connection close failed: {close_error}")
            self._total_created -= 1
            reaped += 1
        if reaped:
            self._condition.notify_all()
        return reaped

    def reap_idle(self, max_idle_seconds: Optional[float] = None) -> int:
        """Reclaim idle checked-out connections (thread-safe public wrapper).

        ``max_idle_seconds`` overrides the configured threshold; the periodic
        monitor passes a longer window than the exhaustion-time reclaim so
        keep-alive connections on request threads are not churned.
        """
        with self._condition:
            return self._reap_idle_unlocked(max_idle_seconds)

    def reclaim_if_idle(self, conn: Any) -> bool:
        """Atomically reclaim ``conn`` if it is not busy; return success.

        Used by the Database monitor pass, which decides *thresholds* (idle
        time / max age from its own metadata) but must not decide *safety*:
        safety lives here, under the pool lock, where ``mark_in_flight`` /
        ``touch`` updates are serialised with the check. A connection with a
        statement in flight, or inside a live owner's open transaction
        (within ``IN_TRANSACTION_ALIVE_GRACE_SECONDS``), is left alone so the
        executing thread is never closed out from under its work and an open
        transaction is never silently aborted. An idle pooled connection is
        removed from ``_available`` and closed (``return_connection`` with
        ``force_close`` cannot do this: idle connections are untracked).

        Returns ``False`` for busy or untracked/already-reclaimed
        connections; the caller keeps its metadata and retries next tick.
        """
        conn_id = id(conn)
        with self._condition:
            self._drain_pending_leases_unlocked()
            if self._closed:
                return False
            usage = self._checked_out.get(conn_id)
            if usage is not None:
                last_used, owner_ident, in_transaction, in_flight = usage
                if in_flight:
                    return False
                if self._cursor_leases.get(conn_id) and self._thread_alive(owner_ident):
                    # Open result set: its reader may still fetch rows.
                    return False
                if (
                    in_transaction
                    and self._thread_alive(owner_ident)
                    and time.monotonic() - last_used
                    < IN_TRANSACTION_ALIVE_GRACE_SECONDS
                ):
                    return False
                self._by_id.pop(conn_id, None)
                self._checked_out.pop(conn_id, None)
                self._cursor_leases.pop(conn_id, None)
                self._in_use.discard(conn_id)
            else:
                for index, available in enumerate(self._available):
                    if available is conn:
                        del self._available[index]
                        break
                else:
                    return False
            self._total_created -= 1
            try:
                conn.close()
            except Exception as close_error:
                import utils.logger as logger

                logger.debug(f"pool: reclaimed connection close failed: {close_error}")
            self._condition.notify_all()
            return True

    @staticmethod
    def _thread_alive(ident: Optional[int]) -> bool:
        """Return True if the thread with the given ident is still running."""
        if ident is None:
            return False
        try:
            return any(t.ident == ident and t.is_alive() for t in threading.enumerate())
        except Exception:
            return False

    def return_connection(self, conn: Any, force_close: bool = False) -> None:
        with self._condition:
            self._drain_pending_leases_unlocked()
            conn_id = id(conn)
            tracked = conn_id in self._in_use
            self._in_use.discard(conn_id)
            self._by_id.pop(conn_id, None)
            self._checked_out.pop(conn_id, None)
            # An explicit return ends every cursor lease on the connection;
            # the caller owns the decision that it is done with it.
            self._cursor_leases.pop(conn_id, None)
            if not tracked:
                # Already reclaimed (closed) by ``_reap_idle_unlocked`` —
                # nothing left to return or account for.
                self._condition.notify_all()
                return
            if force_close:
                try:
                    conn.close()
                except Exception as close_error:
                    import utils.logger as logger

                    logger.debug(f"pool: forced connection close failed: {close_error}")
                self._total_created -= 1
                self._condition.notify_all()
                return

            if len(self._available) < self._max_size:
                self._available.append(conn)
                # Wake every waiter: the FIFO head check decides who proceeds.
                self._condition.notify_all()
            else:
                try:
                    conn.close()
                except Exception as close_error:
                    import utils.logger as logger

                    logger.debug(f"pool: idle connection close failed: {close_error}")
                self._total_created -= 1

    def close(self) -> None:
        """Close every pooled connection and mark the pool closed.

        Called on ``Database.reset()`` / shutdown. Idempotent and
        exception-safe: a connection that is already gone must not stop the
        rest from being closed.
        """
        with self._condition:
            if self._closed:
                return
            self._closed = True
            conns = list(self._available) + list(self._by_id.values())
            self._available.clear()
            self._by_id.clear()
            self._checked_out.clear()
            self._in_use.clear()
            self._cursor_leases.clear()
            self._pending_lease_releases.clear()
            self._total_created = 0
            self._condition.notify_all()

        for conn in conns:
            try:
                conn.close()
            except Exception as close_error:
                import utils.logger as logger

                logger.debug(f"pool: connection closeall entry failed: {close_error}")

    # ``Database.reset()`` still calls ``closeall()`` as a fallback for
    # psycopg2-shaped mocks; keep the alias so that path stays quiet.
    closeall = close

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            active = len(self._in_use)
            idle = len(self._available)
            total = self._total_created
            return {
                "active_connections": active,
                "idle_connections": idle,
                "total_connections": total,
                "max_connections": self._max_size,
                "min_connections": self._min_size,
                "utilization_percent": (active / self._max_size * 100)
                if self._max_size > 0
                else 0.0,
                "wait_count": self._wait_count,
                "avg_wait_time": (self._wait_total / self._wait_count)
                if self._wait_count
                else 0.0,
                "max_wait_time": self._wait_max,
                "wait_queue_depth": len(self._wait_queue),
            }
