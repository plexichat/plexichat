"""Regression: a failed fetch must not strand the cursor or pool connection.

``fetch_one``/``fetch_all`` keep a SELECT connection checked out until the rows
are consumed. When ``fetchone()``/``fetchall()`` itself raised (transport drop,
disk I/O error, ...) the close/release lines below the fetch were skipped, so
the cursor stayed open and the connection stayed checked out in the pool. Under
load, repeated failures could pin every pool slot.
"""

import pytest

from src.core.database.core.execution import DatabaseExecutionMixin


class _FailingCursor:
    def __init__(self):
        self.closed = 0
        self.description = None

    def fetchone(self):
        raise RuntimeError("fetchone exploded")

    def fetchall(self):
        raise RuntimeError("fetchall exploded")

    def close(self):
        self.closed += 1


class _RowCursor:
    def __init__(self, rows):
        self._rows = list(rows)
        self.description = None
        self.closed = 0

    def fetchone(self):
        return self._rows.pop(0) if self._rows else None

    def fetchall(self):
        rows, self._rows = self._rows, []
        return rows

    def close(self):
        self.closed += 1


class _StubDb(DatabaseExecutionMixin):
    """Just enough of the Database protocol to drive the fetch mixin."""

    def __init__(self, cursor):
        self._cursor = cursor
        self.released = 0
        self._query_cache_ttl = 0

    def execute(self, query, params=None, auto_commit=True):
        return self._cursor

    def _cache_get(self, key):
        return None

    def _cache_put(self, key, value, ttl):
        pass

    def _release_conn(self):
        self.released += 1


@pytest.mark.unit
def test_fetch_one_releases_cursor_and_connection_on_fetch_error():
    cursor = _FailingCursor()
    db = _StubDb(cursor)
    with pytest.raises(RuntimeError, match="fetchone exploded"):
        db.fetch_one("SELECT 1")
    assert cursor.closed == 1
    assert db.released == 1


@pytest.mark.unit
def test_fetch_all_releases_cursor_and_connection_on_fetch_error():
    cursor = _FailingCursor()
    db = _StubDb(cursor)
    with pytest.raises(RuntimeError, match="fetchall exploded"):
        db.fetch_all("SELECT 1")
    assert cursor.closed == 1
    assert db.released == 1


@pytest.mark.unit
def test_fetch_one_happy_path_still_closes_and_releases():
    cursor = _RowCursor([{"id": 1}])
    db = _StubDb(cursor)
    assert db.fetch_one("SELECT 1") == {"id": 1}
    assert cursor.closed == 1
    assert db.released == 1


@pytest.mark.unit
def test_fetch_all_happy_path_still_closes_and_releases():
    cursor = _RowCursor([{"id": 1}, {"id": 2}])
    db = _StubDb(cursor)
    assert db.fetch_all("SELECT 1") == [{"id": 1}, {"id": 2}]
    assert cursor.closed == 1
    assert db.released == 1
