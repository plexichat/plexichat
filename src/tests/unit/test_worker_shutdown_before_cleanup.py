"""Regression: module daemon workers must stop before cleanup closes handles.

``PlexichatServer.cleanup`` closes the process-wide DB and Valkey handles, but
the daemon workers started by ``initialize_modules`` kept running: a worker
mid-cycle could write into a closed database. The server now runs registered
worker stop hooks -- signal the loop, join the thread -- before closing
anything. These tests pin the ordering and each worker's cancel/await
behaviour: Stash cleanup, account reaper, DSAR harvester, artifact retention,
webhook delivery, scheduled-message dispatcher and the notification dispatcher.
"""

import threading

import pytest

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


class _FakeAuditLog:
    """Audit-log double: a clean chain and no scheduled entries."""

    def verify_chain(self):
        return True, 0, None


def _make_reaper(db, monkeypatch):
    from src.core.auth.reaper import AccountReaper

    worker = AccountReaper(db)
    worker._config = {"enabled": True}
    worker._reaper_config = {"boot_check_enabled": False, "interval_hours": 1}
    worker._log = _FakeAuditLog()
    return worker


def _make_dsar_harvester(db, monkeypatch):
    import src.core.dsar.audit_log as dsar_audit_log
    from src.core.dsar.harvester import DSARHarvester

    monkeypatch.setattr(dsar_audit_log, "DSARLog", _FakeAuditLog)
    return DSARHarvester(db, {"enabled": True, "harvester": {"interval_hours": 1}})


def _make_retention(db, monkeypatch):
    from src.core.artifacts.retention import RetentionCleanupJob

    worker = RetentionCleanupJob(db, {})
    monkeypatch.setattr(worker, "_interval_seconds", lambda: 3600)
    return worker


def _make_webhook_delivery(db, monkeypatch):
    from src.core.webhooks.delivery import WebhookDeliveryJob

    return WebhookDeliveryJob(db, {"delivery_interval_seconds": 3600})


def _make_scheduled_dispatcher(db, monkeypatch):
    from src.core.messaging.services.scheduled import ScheduledMessageDispatcher

    return ScheduledMessageDispatcher(db, {"dispatch_interval_seconds": 3600})


_WORKER_CASES = (
    ("reaper", _make_reaper, "harvest"),
    ("dsar_harvester", _make_dsar_harvester, "harvest"),
    ("artifact_retention", _make_retention, "run_once"),
    ("webhook_delivery", _make_webhook_delivery, "run_once"),
    ("scheduled_dispatcher", _make_scheduled_dispatcher, "run_once"),
)


@pytest.mark.parametrize(
    "key,factory,cycle_attr",
    _WORKER_CASES,
    ids=[case[0] for case in _WORKER_CASES],
)
def test_cleanup_joins_module_worker_before_closing_db(
    monkeypatch, key, factory, cycle_attr
):
    """Every registered module worker is signalled and joined before close."""
    import src.core.notifications.background as notification_background

    _quiet_cleanup(monkeypatch)
    # This case must not shut down the process-wide notification dispatcher.
    monkeypatch.setattr(notification_background, "_live_dispatchers", [])

    db = _RecordingDb()
    worker = factory(db, monkeypatch)
    entered = threading.Event()

    def blocking_cycle(*args, **kwargs):
        db.write(f"{cycle_attr}-start")
        entered.set()
        # Released by the shutdown hook: an in-flight pass is awaited, not
        # abandoned.
        worker._stop_event.wait(5)
        db.write(f"{cycle_attr}-end")

    monkeypatch.setattr(worker, cycle_attr, blocking_cycle)

    server = PlexichatServer()
    server.db = db
    server._modules[key] = worker

    worker.start()
    thread = worker._thread
    assert thread is not None and thread.is_alive()
    try:
        assert entered.wait(5)
        server.cleanup()

        # The hook joined the worker before the DB was closed: nothing can
        # write through the handle afterwards.
        assert not thread.is_alive()
        assert worker._stop_event.is_set()
        assert db.closed
        assert db.events[-1] == "close"
        assert db.writes_after_close == 0
        assert f"{cycle_attr}-end" in db.events
    finally:
        worker.stop()


def test_cleanup_shuts_down_notification_dispatcher(monkeypatch):
    """The shared notification dispatcher refuses work and drains before close."""
    import src.core.notifications.background as notification_background

    _quiet_cleanup(monkeypatch)
    db = _RecordingDb()
    dispatcher = notification_background.BoundedBackgroundDispatcher(
        "notification-dispatch", queue_bound=4, job_timeout=5.0
    )
    monkeypatch.setattr(notification_background, "_live_dispatchers", [dispatcher])
    monkeypatch.setattr(notification_background, "_shared_dispatcher", dispatcher)

    entered = threading.Event()

    def job():
        db.write("job-start")
        entered.set()
        dispatcher._stop_event.wait(5)
        db.write("job-end")

    assert dispatcher.submit(job, key="shutdown") is True
    assert entered.wait(5)

    server = PlexichatServer()
    server.db = db
    server.cleanup()

    assert db.closed
    assert db.events[-1] == "close"
    assert db.writes_after_close == 0
    assert "job-end" in db.events
    # shutdown() is permanent: no new work may restart the consumer.
    assert dispatcher.submit(lambda: None) is False
