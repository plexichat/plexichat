"""``Database.reap_connections`` must not force-close a busy connection.

The pool's own idle reaper protects two states: a cursor mid-statement
(``mark_in_flight``) and a live owner's open transaction. The monitor-driven
metadata pass in ``Database.reap_connections`` (idle-time / max-age recycling)
bypassed both protections: it force-closed any other thread's connection once
its monitor metadata aged past a threshold, even while that thread was inside
a transaction or executing a long statement. The victim's next statement then
ran on a closed connection (``_get_conn`` transparently reconnects, silently
losing the open transaction and turning its remaining writes into autocommit),
or errored mid-statement.

Recycling of genuinely idle/aged connections must keep working.
"""

import threading
import time
from contextlib import contextmanager

from src.core.database.core import Database

import utils.config as config


@contextmanager
def _temporary_database_config(database_conf: dict):
    old = config.get("database")
    config.set("database", database_conf)
    Database.reset()
    try:
        yield
    finally:
        Database.reset()
        config.set("database", old)


def _db_conf(tmp_path):
    return {
        "type": "sqlite",
        "path": str(tmp_path / "busy.db"),
        "connection_pool": {
            "min_connections": 1,
            "max_connections": 4,
            "max_idle_time": 1,
            "max_connection_age_hours": 0.0001,
        },
        "monitoring": {"log_interval_seconds": 60},
    }


def _conn_is_open(conn) -> bool:
    try:
        _ = conn.in_transaction
    except Exception:
        return False
    return True


def test_reap_does_not_close_other_threads_in_transaction_inflight_conn(tmp_path):
    with _temporary_database_config(_db_conf(tmp_path)):
        db = Database()
        db.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")

        ready = threading.Event()
        release = threading.Event()
        holder: dict = {}

        def worker():
            db.begin_transaction()
            db.execute("INSERT INTO t (v) VALUES ('x')")
            holder["conn"] = db._get_conn()
            holder["conn_id"] = id(holder["conn"])
            ready.set()
            release.wait(timeout=10)
            try:
                db.execute("INSERT INTO t (v) VALUES ('y')")
                db.commit()
                holder["outcome"] = "committed"
            except Exception as exc:  # pragma: no cover - failure path
                holder["outcome"] = f"{type(exc).__name__}: {exc}"

        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        assert ready.wait(timeout=5)
        conn = holder["conn"]
        conn_id = holder["conn_id"]

        # Simulate a long-running statement on the still-open transaction:
        # aged-out monitor metadata AND a cursor in flight (pool truth).
        db._pool.mark_in_flight(conn, True)
        with db.monitor._lock:
            meta = db.monitor._connection_metadata[conn_id]
            meta["last_used"] = time.time() - 100
            meta["created_at"] = time.time() - 100

        reaped: dict = {}

        def reaper():
            reaped["n"] = db.reap_connections()

        reap_thread = threading.Thread(target=reaper, daemon=True)
        reap_thread.start()
        reap_thread.join(timeout=5)
        assert not reap_thread.is_alive()

        # The busy connection survived the monitor reap, with its
        # transaction (and therefore this thread's writes) intact.
        assert _conn_is_open(conn)
        assert conn.in_transaction is True
        assert conn_id in db.monitor._connection_metadata
        assert conn_id in db._pool._in_use

        db._pool.mark_in_flight(conn, False)
        release.set()
        thread.join(timeout=5)
        assert holder.get("outcome") == "committed"

        rows = db.execute("SELECT v FROM t ORDER BY id").fetchall()
        assert [row["v"] for row in rows] == ["x", "y"]


def test_reap_still_recycles_aged_idle_pooled_connection(tmp_path):
    with _temporary_database_config(_db_conf(tmp_path)):
        db = Database()
        db.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
        conn = db._get_conn()
        conn_id = id(conn)
        # Statement done: connection returned to the idle pool (thread-local
        # cleared), but monitor metadata for it lingers (existing behaviour).
        db._release_conn()
        assert db._local.connection is None

        with db.monitor._lock:
            meta = db.monitor._connection_metadata[conn_id]
            meta["last_used"] = time.time() - 100
            meta["created_at"] = time.time() - 100

        assert db.reap_connections() >= 1
        # Recycled: closed and removed from pool accounting/metadata.
        assert _conn_is_open(conn) is False
        assert conn_id not in db.monitor._connection_metadata
        assert conn_id not in db._pool._in_use
        assert conn not in db._pool._available

        # Pool still serves fresh work afterwards.
        db.execute("INSERT INTO t (v) VALUES ('z')")
        rows = db.execute("SELECT v FROM t").fetchall()
        assert [row["v"] for row in rows] == ["z"]
