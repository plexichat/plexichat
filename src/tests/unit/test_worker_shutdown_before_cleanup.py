"""Regression: module daemon workers must stop before cleanup closes handles.

``PlexichatServer.cleanup`` closes the process-wide DB and Valkey handles, but
the daemon workers started by ``initialize_modules`` kept running: a worker
mid-cycle could write into a closed database. The server now runs registered
worker stop hooks -- signal the loop, join the thread -- before closing
anything. These tests pin the ordering and the Stash cleanup worker's
cancel/await behaviour.
"""

import threading

from src.core.suite.stash.cleanup import StashCleanupJob
from src.server.lifecycle import PlexichatServer


class _RecordingDb:
    """DB double that records writes and whether they happened after close."""

    def __init__(self):
        self._lock = threading.Lock()
        self.closed = False
        self.events = []
        self.writes_after_close = 0

    def write(self, kind):
        with self._lock:
            if self.closed:
                self.writes_after_close += 1
            self.events.append(kind)

    def close(self):
        with self._lock:
            self.closed = True
            self.events.append("close")


class _WritingManager:
    """Stash-manager double whose cleanup passes write to the DB."""

    def __init__(self, db):
        self._db = db
        self.first_purge = threading.Event()

    def purge_deleted_items(self, retention_days):
        self._db.write("purge")
        self.first_purge.set()
        return 1

    def cleanup_expired_tickets(self):
        self._db.write("tickets")
        return 1


def _quiet_cleanup(monkeypatch):
    """Keep cleanup() from mutating global state or touching live services."""
    import src.api.routes.version as version_routes
    import src.api.websocket as ws_module
    import src.core.database.valkey_client as valkey_module
    import src.core.database.valkey_node_id as node_id_module

    monkeypatch.setattr(version_routes, "get_server_state", lambda: None)
    monkeypatch.setattr(ws_module, "is_setup", lambda: False)
    monkeypatch.setattr(valkey_module, "get_client", lambda: None)
    monkeypatch.setattr(node_id_module, "release_all", lambda: 0)


def test_cleanup_stops_worker_before_closing_db(monkeypatch):
    _quiet_cleanup(monkeypatch)
    db = _RecordingDb()
    manager = _WritingManager(db)
    job = StashCleanupJob(db)
    monkeypatch.setattr(job, "_resolve_manager", lambda: manager)
    monkeypatch.setattr(job, "_interval_seconds", lambda: 0.001)

    server = PlexichatServer()
    server.db = db
    server._modules["stash_cleanup"] = job

    job.start()
    worker = job._thread
    try:
        assert manager.first_purge.wait(5)
        server.cleanup()

        # The hook joined the worker before the DB was closed: nothing can
        # write through the handle afterwards.
        assert not worker.is_alive()
        assert db.closed
        assert db.events[-1] == "close"
        assert db.writes_after_close == 0
    finally:
        job.stop()


def test_failing_hook_does_not_block_db_close(monkeypatch):
    _quiet_cleanup(monkeypatch)
    db = _RecordingDb()
    server = PlexichatServer()
    server.db = db

    def _boom():
        raise RuntimeError("boom")

    server.register_shutdown_hook("boom", _boom)
    server.register_shutdown_hook("after", lambda: db.events.append("hook"))

    server.cleanup()

    # The failing hook is isolated: the next hook and the close still run.
    assert db.events == ["hook", "close"]


def test_stop_cancels_between_batches_and_awaits_worker(monkeypatch):
    gate = threading.Event()
    entered = threading.Event()
    calls = []

    class _SlowManager:
        def purge_deleted_items(self, retention_days):
            entered.set()
            gate.wait(5)
            calls.append("purge-done")
            return 1

        def cleanup_expired_tickets(self):
            calls.append("tickets")
            return 0

    job = StashCleanupJob(object())
    monkeypatch.setattr(job, "_resolve_manager", lambda: _SlowManager())
    monkeypatch.setattr(job, "_interval_seconds", lambda: 3600)
    job.start()
    try:
        assert entered.wait(5)

        stopped = []
        stopper = threading.Thread(target=lambda: stopped.append(job.stop()))
        stopper.start()
        # stop() awaits the in-flight purge instead of returning early.
        stopper.join(0.2)
        assert stopper.is_alive()

        gate.set()
        stopper.join(5)
        assert stopped == [True]
        # Shutdown began during the purge: the ticket batch never starts.
        assert calls == ["purge-done"]
    finally:
        gate.set()
        job.stop()


def test_stop_reports_incomplete_drain_instead_of_pretending(monkeypatch):
    gate = threading.Event()
    entered = threading.Event()

    class _StuckManager:
        def purge_deleted_items(self, retention_days):
            entered.set()
            gate.wait(5)
            return 1

        def cleanup_expired_tickets(self):
            return 0

    job = StashCleanupJob(object())
    monkeypatch.setattr(job, "_resolve_manager", lambda: _StuckManager())
    monkeypatch.setattr(job, "_interval_seconds", lambda: 3600)
    job.start()
    try:
        assert entered.wait(5)
        # A pass outliving the bounded join is reported, not hidden.
        assert job.stop(timeout=0.05) is False

        # A worker that did not drain must not be duplicated by a restart.
        old_thread = job._thread
        job.start()
        assert job._thread is old_thread

        gate.set()
        assert job.stop(timeout=5) is True
    finally:
        gate.set()
        job.stop()
