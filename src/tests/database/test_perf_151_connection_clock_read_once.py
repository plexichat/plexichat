"""PERF-151: a connection acquisition must read the clock only once.

The acquisition path stamps several bookkeeping fields with the same instant.
It used to call ``time.time()`` once per field; it must now take a single
reading and reuse it.
"""

import threading
from unittest.mock import patch

from src.core.database.core import connection as connection_module
from src.core.database.core.connection import DatabaseConnectionMixin


class _Clock:
    """Deterministic clock that counts reads."""

    def __init__(self, value=1_700_000_000.5):
        self.value = value
        self.calls = 0

    def time(self):
        self.calls += 1
        return self.value


class _Connection:
    in_transaction = False


class _Engine:
    def __init__(self):
        self.connection = _Connection()

    def connect(self, pool=None):
        return self.connection


class _Monitor:
    def __init__(self):
        self.acquisitions = []
        self.metadata = {}

    def record_acquisition(self, duration):
        self.acquisitions.append(duration)

    def add_connection_metadata(self, conn_id, metadata):
        self.metadata[conn_id] = metadata


class _DB(DatabaseConnectionMixin):
    def __init__(self, engine, monitor):
        self._lock = threading.RLock()
        self._local = threading.local()
        self.engine = engine
        self._pool = None
        self.config = {}
        self.monitor = monitor
        self.type = "stub"


def test_connect_reuses_single_clock_read_for_bookkeeping():
    engine = _Engine()
    monitor = _Monitor()
    db = _DB(engine, monitor)
    clock = _Clock()

    with patch.object(connection_module, "time", clock):
        conn = db.connect()

    assert conn is engine.connection
    # one read for the start, one for the elapsed duration, one for all
    # bookkeeping timestamps -- no per-field clock reads.
    assert clock.calls == 3
    assert len(monitor.acquisitions) == 1

    metadata = monitor.metadata[id(conn)]
    assert metadata["created_at"] == clock.value
    assert metadata["last_used"] == clock.value
    assert metadata["acquired_at"] == clock.value
    assert db._local.last_valid_check == clock.value
