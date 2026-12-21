"""Focused regression test for fair connection acquisition and wait metrics.

Before: a saturated pool used ``Condition.notify()``, which wakes an arbitrary
waiter. Under sustained contention a late arrival could repeatedly beat a
thread that had been parked longer, and pool-wait time was recorded nowhere
(``DatabaseMonitor.record_pool_wait`` was never called). After: waiters queue
FIFO, only the head may consume a returned connection, and every completed
wait is counted, timed, surfaced in ``get_stats()`` and forwarded to the
monitor.
"""

import threading
import time

import pytest

import utils.config as config
from src.core.database.core import Database
from src.core.database.engines.pool import ConnectionPool


class _Conn:
    pass


def _wait_for(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


class TestFairAcquisition:
    def test_waiters_are_served_in_arrival_order(self):
        pool = ConnectionPool(lambda: _Conn(), min_size=0, max_size=1, label="test")
        first = pool.get_connection(timeout=1)
        acquired = []
        release = {"B": threading.Event(), "C": threading.Event()}

        def waiter(name):
            conn = pool.get_connection(timeout=3)
            acquired.append(name)
            release[name].wait(3)
            pool.return_connection(conn)

        threads = [threading.Thread(target=waiter, args=(name,)) for name in ("B", "C")]
        try:
            threads[0].start()
            assert _wait_for(lambda: len(pool._wait_queue) == 1)
            threads[1].start()
            assert _wait_for(lambda: len(pool._wait_queue) == 2)
            assert list(pool._wait_queue)[0] is not list(pool._wait_queue)[1]

            # One connection returns: only B (the head) may take it.
            pool.return_connection(first)
            assert _wait_for(lambda: "B" in acquired)
            assert acquired == ["B"], f"C overtook B: {acquired}"

            # B returns its connection; now C is head and may proceed.
            release["B"].set()
            assert _wait_for(lambda: "C" in acquired)
            assert acquired == ["B", "C"]
        finally:
            release["B"].set()
            release["C"].set()
            for thread in threads:
                thread.join(timeout=3)

    def test_late_arrival_cannot_bypass_queued_waiter(self):
        """A caller that never queued must not steal a returned connection.

        Interleaving reproduced: waiter B is parked in the FIFO queue, a
        connection is returned (so one is available and ``notify_all`` fires),
        and a late arrival C grabs the condition lock before B is scheduled.
        C registered no token because a connection was available when it
        arrived, and the old head check treated "no token" as "head" -- so C
        consumed the connection and B stayed parked. Under sustained load the
        same pattern (a busy thread re-taking its own just-returned
        connection) starves queued waiters until they time out.
        """
        pool = ConnectionPool(lambda: _Conn(), min_size=0, max_size=1, label="test")
        held = pool.get_connection(timeout=1)
        head = object()
        with pool._condition:
            pool._wait_queue.append(head)  # B, parked first
            pool._available.append(held)  # a connection was just returned
        try:
            # C is a late arrival: it must wait its turn, not take B's turn.
            with pytest.raises(TimeoutError):
                pool.get_connection(timeout=0.05)
        finally:
            with pool._condition:
                if head in pool._wait_queue:
                    pool._wait_queue.remove(head)
                if held in pool._available:
                    pool._available.remove(held)
            pool.return_connection(held)

        # Once the queue drains, acquisition works normally again.
        assert pool.get_connection(timeout=0.5) is held
        pool.return_connection(held)

    def test_parked_unqueued_waiter_keeps_its_turn_over_later_arrival(self):
        """A caller parked without a queue slot must not be overtaken.

        Interleaving reproduced: W arrives while a connection is available
        but an older waiter H is queued, so W parks without registering a
        token. H then consumes the connection, leaving W parked and
        headless. A later arrival M registers a token and -- because W is
        invisible to the queue -- becomes the head, so M takes the next
        returned connection although W has waited longer. Under sustained
        fan-out every new arrival can repeat that and starve W until it
        times out.
        """
        pool = ConnectionPool(lambda: _Conn(), min_size=0, max_size=1, label="test")
        first = pool.get_connection(timeout=1)
        with pool._condition:
            older = object()
            pool._wait_queue.append(older)  # H, parked first
            returned = _Conn()
            pool._available.append(returned)  # a connection was just returned
        acquired = []
        release = threading.Event()

        def waiter(name, timeout):
            try:
                conn = pool.get_connection(timeout=timeout)
            except Exception:
                return
            acquired.append(name)
            release.wait(3)
            pool.return_connection(conn)

        w = threading.Thread(target=waiter, args=("W", 3))
        m = None
        first_returned = False
        try:
            w.start()
            # Every parked waiter must hold a queue slot, or later arrivals
            # cannot see that it is ahead of them.
            assert _wait_for(lambda: len(pool._wait_queue) == 2), (
                "parked waiter did not join the wait queue"
            )
            with pool._condition:
                # H consumed the returned connection; W is now head.
                pool._wait_queue.remove(older)
                pool._available.remove(returned)
            m = threading.Thread(target=waiter, args=("M", 3))
            m.start()
            assert _wait_for(lambda: len(pool._wait_queue) == 2)  # W + M
            pool.return_connection(first)
            first_returned = True
            assert _wait_for(lambda: acquired == ["W"]), (
                f"later arrival overtook parked waiter: {acquired}"
            )
            release.set()
            assert _wait_for(lambda: acquired == ["W", "M"])
        finally:
            release.set()
            with pool._condition:
                if older in pool._wait_queue:
                    pool._wait_queue.remove(older)
                if returned in pool._available:
                    pool._available.remove(returned)
            if not first_returned:
                pool.return_connection(first)
            w.join(timeout=5)
            if m is not None:
                m.join(timeout=5)

    def test_timed_out_waiter_leaves_no_queue_slot(self):
        pool = ConnectionPool(lambda: _Conn(), min_size=0, max_size=1)
        first = pool.get_connection(timeout=1)
        try:
            with pytest.raises(TimeoutError):
                pool.get_connection(timeout=0.05)
            stats = pool.get_stats()
            assert stats["wait_queue_depth"] == 0
            assert stats["wait_count"] == 1
        finally:
            pool.return_connection(first)
        assert pool.get_connection(timeout=1) is not None

    def test_wait_metrics_and_observer(self):
        observed = []
        pool = ConnectionPool(lambda: _Conn(), min_size=0, max_size=1)
        pool.set_wait_observer(observed.append)
        first = pool.get_connection(timeout=1)

        done = threading.Event()

        def waiter():
            conn = pool.get_connection(timeout=3)
            pool.return_connection(conn)
            done.set()

        thread = threading.Thread(target=waiter)
        try:
            thread.start()
            assert _wait_for(lambda: len(pool._wait_queue) == 1)
            time.sleep(0.02)  # make the wait measurable
            pool.return_connection(first)
            assert done.wait(3)
        finally:
            thread.join(timeout=3)

        assert len(observed) == 1
        assert observed[0] > 0
        stats = pool.get_stats()
        assert stats["wait_count"] == 1
        assert stats["avg_wait_time"] > 0
        assert stats["max_wait_time"] >= stats["avg_wait_time"]
        assert stats["wait_queue_depth"] == 0


class TestCreateOutsidePoolLock:
    """Connection creation must not run while the pool lock is held.

    Measured residual after the checkout lock was narrowed: with a 0.5s
    ``create_conn``, another thread's ``return_connection`` stalled ~500ms
    waiting for the pool lock. ``get_connection`` now reserves the capacity
    slot under the lock and opens the connection outside it.
    """

    def test_return_connection_is_not_blocked_by_slow_creation(self):
        create_started = threading.Event()
        release_create = threading.Event()
        hold_seconds = 1.0
        calls = []

        def create():
            calls.append(1)
            if len(calls) > 1:  # skip the eager warm connection
                create_started.set()
                release_create.wait(hold_seconds)
            return _Conn()

        pool = ConnectionPool(create, min_size=1, max_size=2, label="test")
        held = pool.get_connection(timeout=1)

        def creator():
            conn = pool.get_connection(timeout=5)
            pool.return_connection(conn)

        thread = threading.Thread(target=creator)
        try:
            thread.start()
            assert create_started.wait(2), "creator never entered create_conn()"
            started = time.monotonic()
            pool.return_connection(held)
            elapsed = time.monotonic() - started
            assert elapsed < hold_seconds / 2, (
                f"return_connection stalled {elapsed:.3f}s behind a slow "
                "connection creation holding the pool lock"
            )
        finally:
            release_create.set()
            thread.join(timeout=5)
            pool.close()

    def test_creation_in_flight_still_counts_against_max_size(self):
        create_started = threading.Event()
        release_create = threading.Event()
        calls = []

        def create():
            calls.append(1)
            create_started.set()
            release_create.wait(0.5)
            return _Conn()

        pool = ConnectionPool(create, min_size=0, max_size=1, label="test")

        def creator():
            conn = pool.get_connection(timeout=5)
            pool.return_connection(conn)

        thread = threading.Thread(target=creator)
        try:
            thread.start()
            assert create_started.wait(2), "creator never entered create_conn()"
            # The in-flight creation already owns the only slot: a second
            # caller must wait (and time out), not open another connection.
            with pytest.raises(TimeoutError):
                pool.get_connection(timeout=0.1)
            assert len(calls) == 1, "a second caller created past max_size"
            assert pool.get_stats()["total_connections"] == 1
        finally:
            release_create.set()
            thread.join(timeout=5)
            pool.close()


class TestMonitorWaitIntegration:
    def test_monitor_receives_pool_wait_duration(self, tmp_path):
        Database.reset()
        config.setup(
            config_path=str(tmp_path / "config.yaml"),
            default_config={
                "database": {
                    "type": "sqlite",
                    "path": str(tmp_path / "pool.db"),
                    "connection_pool": {
                        "min_connections": 0,
                        "max_connections": 1,
                    },
                }
            },
        )
        Database.reset()
        db = Database()
        db.connect()  # main thread holds the single pooled connection
        done = threading.Event()

        def waiter():
            worker = Database()
            worker.connect()
            worker.close()
            done.set()

        thread = threading.Thread(target=waiter)
        try:
            thread.start()
            assert db._pool is not None
            assert _wait_for(lambda: len(db._pool._wait_queue) == 1)  # pyright: ignore[reportAttributeAccessIssue]
            db._release_conn()
            assert done.wait(3)
            waits = list(db.monitor._connection_pool_waits)
        finally:
            thread.join(timeout=3)
            try:
                db._release_conn()
            except Exception:
                pass
            db.close()
            Database.reset()

        assert len(waits) >= 1
        assert waits[-1][1] > 0
