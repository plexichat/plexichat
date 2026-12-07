"""A read-then-write SQLite transaction must wait for a sibling writer.

SQLite's deferred ``BEGIN`` only takes a read snapshot. Upgrading that
snapshot to a write after another connection committed makes SQLite return
``SQLITE_BUSY`` immediately -- the busy handler is deliberately *not*
invoked for this case (it could deadlock), so even a multi-second
``PRAGMA busy_timeout`` cannot save the transaction. The transaction API now
opens SQLite transactions with ``BEGIN IMMEDIATE``, which takes the write
lock up front where the busy handler does apply.

BEFORE: the UPDATE inside the transaction raised
``sqlite3.OperationalError: database is locked`` in ~0 ms and the transaction
rolled back.
AFTER: ``BEGIN`` waited for the holder to commit, the SELECT observed the
committed value and the transaction committed -- scalar busy-error count 0.
"""

import threading

import pytest

import utils.config as config
from src.core.database.core import Database

HOLD_SECONDS = 0.4


@pytest.fixture
def busy_db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "busy.db"),
                "connection_pool": {
                    "min_connections": 2,
                    "max_connections": 4,
                    "busy_timeout": 5000,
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
    db.connect()
    db.execute("CREATE TABLE counters (id INTEGER PRIMARY KEY, value INTEGER NOT NULL)")
    db.execute("INSERT INTO counters (value) VALUES (0)")
    db.close()
    yield
    Database.reset()


def test_read_then_write_transaction_waits_instead_of_failing(busy_db):
    holder_ready = threading.Event()
    holder_release = threading.Event()
    holder_errors = []

    def holder():
        hdb = Database()
        try:
            # Take the write lock and keep it until released below.
            hdb.begin_transaction()
            hdb.execute("UPDATE counters SET value = value + 1 WHERE id = 1")
            holder_ready.set()
            holder_release.wait(timeout=HOLD_SECONDS + 10)
            hdb.commit()
        except Exception as exc:  # pragma: no cover - failure reporting
            holder_errors.append(exc)
            holder_ready.set()
        finally:
            try:
                hdb.close()
            except Exception:
                pass

    thread = threading.Thread(target=holder)
    thread.start()
    assert holder_ready.wait(timeout=10), "holder never acquired the write lock"
    # Commit after a short hold even if the main thread is still blocked.
    threading.Timer(HOLD_SECONDS, holder_release.set).start()

    db = Database()
    busy_errors = []
    seen = None
    try:
        db.begin_transaction()  # BEGIN IMMEDIATE: must wait for the holder
        row = db.fetch_one("SELECT value FROM counters WHERE id = 1")
        seen = row["value"] if row else None
        db.execute("UPDATE counters SET value = value + 1 WHERE id = 1")
        db.commit()
    except Exception as exc:
        busy_errors.append(exc)
        try:
            db.rollback()
        except Exception:
            pass
    finally:
        holder_release.set()
        thread.join(timeout=10)
        try:
            db.close()
        except Exception:
            pass

    assert holder_errors == []
    # The scalar under test: zero SQLITE_BUSY failures despite contention.
    assert busy_errors == []
    # Serialised after the holder: its committed increment is visible.
    assert seen == 1
