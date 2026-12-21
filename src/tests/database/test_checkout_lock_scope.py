"""Regression test for the scope of ``Database._lock`` during checkout.

``Database.connect()`` used to wrap the whole checkout in ``with self._lock``,
including the blocking ``pool.get_connection()``. Under pool exhaustion each
waiter's ``connect_timeout`` therefore only started after the previous waiter
gave up: a queue of N threads took N * timeout (measured 0.2s, 0.4s, ... 1.6s
for 8 threads with a 0.2s timeout), and a thread could not pick up a connection
returned by another thread while the lock holder slept.

The lock now covers only one-time pool creation and the thread-local
bookkeeping; waiters park in the pool's FIFO queue concurrently, each with its
own deadline.
"""

import threading
import time

import utils.config as config
from src.core.database.core import Database


def _wait_for(predicate, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.005)
    return predicate()


def test_exhausted_pool_waiters_park_concurrently(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "checkout.db"),
                "connection_pool": {
                    "min_connections": 1,
                    "max_connections": 1,
                    # Long enough that a serialized waiter cannot reach the
                    # pool within the assertion window below.
                    "connect_timeout": 2,
                },
            }
        },
    )
    Database.reset()
    db = Database()
    db.connect()  # this thread holds the only pooled connection
    pool = db._pool
    assert pool is not None
    workers = []

    def waiter():
        worker = Database()
        try:
            worker.connect()
        except Exception:
            pass
        finally:
            worker.close()

    try:
        first = threading.Thread(target=waiter)
        workers.append(first)
        first.start()
        assert _wait_for(lambda: len(pool._wait_queue) == 1), (
            "first waiter never parked in the pool queue"
        )

        second = threading.Thread(target=waiter)
        workers.append(second)
        second.start()
        # Both waiters must be parked at once. While connect() held the
        # instance lock across the acquire, the second waiter could not even
        # enter get_connection() until the first one timed out, so the queue
        # depth stayed at one for ~connect_timeout seconds.
        assert _wait_for(lambda: len(pool._wait_queue) == 2, timeout=0.5), (
            "second waiter could not park until the first one timed out: "
            "Database._lock is held across the blocking pool acquire"
        )
    finally:
        db.close()  # hand the only connection back so both waiters finish
        for worker in workers:
            worker.join(5)
        Database.reset()
