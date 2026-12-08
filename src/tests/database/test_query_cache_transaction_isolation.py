"""A transaction's uncommitted reads must not leak through the shared query cache.

``Database.fetch_one``/``fetch_all`` memoise SELECT results in a *per-instance*
(in-process) query-result cache shared by every thread of the process, keyed on
SQL + params with a short TTL. Writes through the same instance clear it, but
the cache was not transaction-aware: a SELECT issued inside an open transaction
was served from -- and written into -- that shared cache. A row the transaction
had just updated therefore became visible to OTHER threads/connections as if it
were committed, even though the transaction later rolled back. That dirty read
outlived the rollback for the rest of the TTL, and it also let one thread's
transaction snapshot answer another thread's read.

The fix bypasses the cache (both lookup and fill) while the calling thread is
inside a transaction, so only committed statements populate it. Reads outside a
transaction keep the existing cache behaviour (pinned below).
"""

from __future__ import annotations

import threading

import pytest
import utils.config as config
from src.core.database.core import Database

pytestmark = [pytest.mark.unit]

_SQL = "SELECT value FROM items WHERE id = ?"
_PARAMS = (1,)


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "query_cache_transaction.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, value TEXT)")
    instance.execute("INSERT INTO items (id, value) VALUES (1, 'committed')")
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _value(rows):
    """The single ``value`` column from a fetch_one dict or fetch_all list."""
    if rows is None:
        return None
    if isinstance(rows, dict):
        return rows.get("value")
    return rows[0].get("value") if rows else None


@pytest.mark.parametrize("fetcher", ["fetch_one", "fetch_all"])
def test_uncommitted_transaction_read_is_not_shared_with_other_threads(db, fetcher):
    """A transaction's own uncommitted UPDATE must stay invisible to peers."""
    read = getattr(db, fetcher)
    ready = threading.Event()
    release = threading.Event()
    outcome: dict = {}

    def transaction_thread() -> None:
        try:
            db.begin_transaction()
            db.execute("UPDATE items SET value = 'uncommitted' WHERE id = 1")
            # The transaction's connection sees its own uncommitted write.
            outcome["tx_read"] = read(_SQL, _PARAMS)
            ready.set()
            release.wait(10)
            db.rollback()
        finally:
            ready.set()

    thread = threading.Thread(target=transaction_thread, daemon=True)
    thread.start()
    assert ready.wait(10), "transaction thread never reached its read"

    # Another thread = another pooled connection outside the transaction. The
    # committed row is still 'committed'; it must never observe the other
    # transaction's uncommitted value through the process-wide query cache.
    outside = read(_SQL, _PARAMS)

    release.set()
    thread.join(10)

    assert _value(outcome["tx_read"]) == "uncommitted"
    assert _value(outside) == "committed", (
        "another thread observed this transaction's uncommitted row: the shared "
        "query cache served a dirty read"
    )
    prefix = "one" if fetcher == "fetch_one" else "all"
    with db._query_cache_lock:
        assert f"{prefix}:{_SQL}:{_PARAMS}" not in db._query_cache, (
            "a read inside an open transaction filled the process-wide cache"
        )


def test_read_outside_a_transaction_stays_cached(db):
    """Scoping control: the fix is transaction-only, not a global cache off."""
    with db._query_cache_lock:
        db._query_cache.clear()

    assert db.fetch_one(_SQL, _PARAMS) == {"value": "committed"}
    with db._query_cache_lock:
        assert f"one:{_SQL}:{_PARAMS}" in db._query_cache
