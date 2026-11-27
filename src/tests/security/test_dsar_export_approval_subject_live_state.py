"""An approved DSAR export must re-check its target subject's live state.

A ``dsar_requests`` row is an approval record: it is filed and approved while
the data subject is active, then consumed later by the background harvester
or by admin-triggered manual generation, both of which bypass HTTP auth. The
subject may be locked (``account_locked = 1``), deletion-frozen/purged, or
deleted outright after approval. Re-reading only the request row's status let
those workers write a fresh PII archive for an account that is no longer
active. These regressions pin a fail-closed subject-state check at both
approval-consumption points.
"""

import pytest

from src.core.dsar import harvester as harvester_mod
from src.core.dsar.harvester import DSARHarvester
from src.core.dsar.manager import DSARManager


pytestmark = [pytest.mark.unit, pytest.mark.security]


class _FakeDB:
    def __init__(self, user_row, raise_on_read=False):
        self.user_row = user_row
        self.raise_on_read = raise_on_read
        self.executed = []

    def fetch_one(self, sql, params=()):
        if "auth_users" in " ".join(str(sql).lower().split()):
            if self.raise_on_read:
                raise RuntimeError("db unavailable")
            return self.user_row
        raise AssertionError("unexpected fetch: " + str(sql))

    def execute(self, sql, params=()):
        self.executed.append(
            (" ".join(str(sql).lower().split()), tuple(params or ()))
        )
        return type("Cursor", (), {"rowcount": 1})()


class _SpyCollector:
    calls = []

    def __init__(self, db, config=None):
        pass

    def collect_all(self, user_id):
        type(self).calls.append(user_id)
        return {}


class _FakeGenerator:
    backend_name = "fake"

    def __init__(self, db):
        pass

    def generate_json(self, data, request_id, user_id):
        return "scratch/export", "checksum", 2

    def generate_zip(self, data, request_id, user_id, parts=None):
        return "scratch/export", "checksum", 2

    def delete(self, path):
        return True


class _FakeLog:
    def __init__(self, *args, **kwargs):
        pass

    def log_event(self, *args, **kwargs):
        pass

    def log_export_event(self, *args, **kwargs):
        pass

    def log_deletion_event(self, *args, **kwargs):
        pass


def _run_harvester(monkeypatch, user_row, raise_on_read=False):
    from src.core.dsar import audit_log as audit_log_mod

    _SpyCollector.calls = []
    db = _FakeDB(user_row, raise_on_read)
    monkeypatch.setattr(harvester_mod, "DataCollector", _SpyCollector)
    monkeypatch.setattr(harvester_mod, "ExportFormatGenerator", _FakeGenerator)
    monkeypatch.setattr(harvester_mod, "build_json_envelope_bytes", lambda *a, **k: b"{}")
    monkeypatch.setattr(harvester_mod, "assert_export_ready", lambda *a, **k: None)
    monkeypatch.setattr(audit_log_mod, "DSARLog", _FakeLog)
    harvester = DSARHarvester(db, {"harvester": {}})
    harvester._process_request({"id": 7001, "user_id": 42, "format": "json"})
    return db, list(_SpyCollector.calls)


def test_locked_export_subject_denies_harvester_generation(monkeypatch):
    db, calls = _run_harvester(
        monkeypatch, {"account_locked": 1, "deletion_status": "active"}
    )
    assert calls == [], "a locked subject's approved export was collected"
    assert all("generating" not in sql for sql, _ in db.executed), (
        "no 'generating' claim may be issued for a locked subject"
    )


def test_frozen_export_subject_denies_harvester_generation(monkeypatch):
    db, calls = _run_harvester(
        monkeypatch, {"account_locked": 0, "deletion_status": "frozen"}
    )
    assert calls == []
    assert all("generating" not in sql for sql, _ in db.executed)


def test_deleted_export_subject_denies_harvester_generation(monkeypatch):
    db, calls = _run_harvester(monkeypatch, None)
    assert calls == []
    assert all("generating" not in sql for sql, _ in db.executed)


def test_unreadable_export_subject_denies_harvester_generation(monkeypatch):
    db, calls = _run_harvester(monkeypatch, None, raise_on_read=True)
    assert calls == []
    assert all("generating" not in sql for sql, _ in db.executed)


def test_active_export_subject_still_generates(monkeypatch):
    _db, calls = _run_harvester(
        monkeypatch, {"account_locked": 0, "deletion_status": "active"}
    )
    assert calls == [42]


def test_manual_generation_denies_locked_subject(monkeypatch):
    db = _FakeDB({"account_locked": 1, "deletion_status": "active"})
    request = {
        "id": 7001,
        "user_id": 42,
        "format": "json",
        "status": "approved",
        "admin_id": None,
    }

    def _fetch(sql, params=()):
        return request if "dsar_requests" in str(sql).lower() else db.user_row

    monkeypatch.setattr(db, "fetch_one", _fetch)
    mgr = DSARManager.__new__(DSARManager)
    mgr._db = db
    with pytest.raises(ValueError):
        mgr.generate_manual(7001, 99)
    assert not db.executed, "a locked subject's approval was consumed manually"
