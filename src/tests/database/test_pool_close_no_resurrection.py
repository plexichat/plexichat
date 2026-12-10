"""A closed connection pool must stay closed.

``ConnectionPool.close()`` drains every connection, zeroes the counters and
marks the pool closed. But ``get_connection()`` never consulted that flag:
a post-close checkout saw ``total_created == 0 < max_size`` and silently
created a fresh connection on the supposedly drained pool, and a thread
already parked in the FIFO wait queue at close time was woken by
``close()``'s ``notify_all()``, re-checked capacity against the zeroed
counters, and resurrected the pool instead of failing. That defeats
``Database.reset()`` / shutdown draining: stale holders keep opening
connections against a pool operators believe is closed.

The PostgreSQL reset branch routes through ``pool.close()``; the SQLite
branch drains manually and must set the same closed flag.
"""

import threading
import time
from contextlib import contextmanager

import pytest

from src.core.database.core import Database
from src.core.database.engines.pool import ConnectionPool

import utils.config as config


class _FakeConn:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def _make_pool(max_size=2):
    created = []

    def create():
        conn = _FakeConn()
        created.append(conn)
        return conn

    pool = ConnectionPool(create, min_size=1, max_size=max_size)
    return pool, created


def test_get_connection_after_close_raises_and_creates_nothing():
    pool, created = _make_pool()
    pool.close()
    count_after_close = len(created)

    with pytest.raises(RuntimeError, match="connection pool is closed"):
        pool.get_connection(timeout=1)

    assert len(created) == count_after_close
    assert pool.get_stats()["total_connections"] == 0


def test_blocked_waiter_fails_on_close_instead_of_resurrecting():
    pool, created = _make_pool(max_size=1)
    held = pool.get_connection(timeout=1)

    outcome = {}

    def waiter():
        try:
            outcome["conn"] = pool.get_connection(timeout=10)
        except BaseException as exc:  # noqa: BLE001 - asserted below
            outcome["error"] = exc

    thread = threading.Thread(target=waiter, daemon=True)
    thread.start()
    deadline = time.monotonic() + 5
    while pool.get_stats()["wait_queue_depth"] < 1 and time.monotonic() < deadline:
        time.sleep(0.01)
    assert pool.get_stats()["wait_queue_depth"] == 1

    pool.close()
    thread.join(timeout=5)

    assert not thread.is_alive()
    assert isinstance(outcome.get("error"), RuntimeError)
    assert "conn" not in outcome
    # close() drained the held connection; the waiter created nothing new.
    assert held.closed is True
    assert len(created) == 1
    assert pool.get_stats()["total_connections"] == 0


@contextmanager
def _temporary_database_config(database_conf):
    old = config.get("database")
    config.set("database", database_conf)
    Database.reset()
    try:
        yield
    finally:
        Database.reset()
        config.set("database", old)


def test_database_reset_marks_sqlite_pool_closed(tmp_path):
    conf = {
        "type": "sqlite",
        "path": str(tmp_path / "closed.db"),
        "connection_pool": {"min_connections": 1, "max_connections": 2},
        "monitoring": {"log_interval_seconds": 60},
    }
    with _temporary_database_config(conf):
        db = Database()
        db.connect()
        old_pool = db._pool
        assert old_pool is not None
        assert old_pool._closed is False

        Database.reset()

        assert old_pool._closed is True
        with pytest.raises(RuntimeError, match="connection pool is closed"):
            old_pool.get_connection(timeout=1)
