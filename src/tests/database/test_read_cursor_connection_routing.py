"""Regression: a row-returning statement with leading SQL comments keeps its
pooled connection until the caller consumes the cursor.

``DatabaseExecutionMixin.execute()`` decides whether to return the checked-out
connection to the pool immediately (writes) or leave it checked out for the
caller to fetch from (SELECT-like reads). That decision used to be made on the
raw SQL with ``query.strip().upper().startswith(...)``, so a comment-prefixed
read (``-- note\\nSELECT ...``, ``/* lead */ SELECT ...``) was misclassified as
a write and released before ``fetchone()`` could run. Under concurrent workers
another thread could claim that connection and reset the statement underneath
the live cursor (IndexError / rows from the wrong query).
"""

import threading

import pytest

from src.core.database.core.execution import DatabaseExecutionMixin


class _Cursor:
    description = None
    lastrowid = None
    rowcount = 0

    def __init__(self):
        self.executed = 0

    def execute(self, *args, **kwargs):
        self.executed += 1
        return self

    def close(self):
        pass


class _Conn:
    def __init__(self):
        self._cursor = _Cursor()

    def cursor(self):
        return self._cursor


class _Monitor:
    def record_query_execution(self, ms):
        pass

    def record_error(self, name):
        pass


class _Local:
    def __init__(self):
        self.connection = None
        self.last_insert_rowid = None


class _StubDb(DatabaseExecutionMixin):
    """Minimal protocol surface needed to drive ``execute()`` directly."""

    type = "sqlite"
    _query_cache = {}
    _query_cache_ttl = 0
    _query_cache_lock = threading.RLock()
    _statement_cache = None
    _pool = None
    monitor = _Monitor()
    _slow_query_threshold_ms = 10**9
    _alert_on_slow_queries = True
    transaction_depth = 0
    in_transaction = False

    def __init__(self):
        self._local = _Local()
        self.released = 0

    def _get_conn(self, auto_connect=True):
        if self._local.connection is None:
            self._local.connection = _Conn()
        return self._local.connection

    def _validate_transaction_state(self):
        pass

    def _handle_execution_error(self, *args):
        pass

    def _commit_strict(self, *args):
        pass

    def _mark_pool_in_flight(self, *args):
        pass

    def _release_conn(self):
        self.released += 1
        self._local.connection = None


@pytest.mark.unit
@pytest.mark.parametrize(
    "prefix",
    [
        "-- note\n",
        "/* lead */ ",
        "# note\n",
        "  -- first\n -- second\n",
        " \n\t ",
    ],
)
def test_comment_prefixed_select_keeps_connection_for_fetch(prefix):
    db = _StubDb()
    cursor = db.execute(f"{prefix}SELECT id FROM items")
    assert db.released == 0, (
        "execute() returned the connection to the pool before rows were "
        f"fetched for {prefix + 'SELECT id FROM items'!r}"
    )
    assert isinstance(cursor, _Cursor)
    assert cursor.executed == 1
    assert db._local.connection is not None


@pytest.mark.unit
def test_write_still_releases_connection_after_execute():
    # Guard against over-correcting: non-row-returning statements must still
    # hand their connection back immediately so the pool is not starved.
    db = _StubDb()
    db.execute("UPDATE items SET id = 1")
    assert db.released == 1
    assert db._local.connection is None
