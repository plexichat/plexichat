"""Harvest consumption re-checks the approved subject's live account state.

An approved ``dsar_requests`` row is a deferred capability: the background
harvester consumes it later, outside HTTP auth. The admin lock/status-toggle
and the deletion-freeze paths update ``auth_users`` directly, so a subject can
be locked, frozen, purged or deleted between approval and consumption. These
regressions pin a fail-closed live-state check at that consumption point.
"""

import pytest

from src.core.dsar import audit_log as audit_log_mod
from src.core.dsar import harvester as harvester_mod
from src.core.dsar.harvester import DSARHarvester


pytestmark = [pytest.mark.unit, pytest.mark.security]


class _FakeDB:
    def __init__(self, owner, raise_on_read=False):
        self.owner = owner
        self.raise_on_read = raise_on_read
        self.executed = []

    def fetch_one(self, sql, params=()):
        if "auth_users" in " ".join(str(sql).lower().split()):
            if self.raise_on_read:
                raise RuntimeError("db unavailable")
            return self.owner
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
        return {"user_id": 42}


class _FakeGenerator:
    backend_name = "fake"

    def __init__(self, db=None):
        pass

    def generate_json(self, data, request_id, user_id):
        return "scratch/export", "cs", 2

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


def _run(monkeypatch, owner, raise_on_read=False):
    _SpyCollector.calls = []
    db = _FakeDB(owner, raise_on_read)
    monkeypatch.setattr(harvester_mod, "DataCollector", _SpyCollector)
    monkeypatch.setattr(harvester_mod, "ExportFormatGenerator", _FakeGenerator)
    monkeypatch.setattr(harvester_mod, "assert_export_ready", lambda *a, **k: None)
    monkeypatch.setattr(audit_log_mod, "DSARLog", _FakeLog)
    harvester = DSARHarvester(db, {"harvester": {}})
    harvester._process_request({"id": 7001, "user_id": 42, "format": "json"})
    return db, list(_SpyCollector.calls)


@pytest.mark.parametrize(
    "owner,raise_on_read",
    [
        ({"account_locked": 1, "deletion_status": "active"}, False),
        ({"account_locked": 0, "deletion_status": "frozen"}, False),
        ({"account_locked": 0, "deletion_status": "purged"}, False),
        (None, False),
        (None, True),
    ],
)
def test_inactive_subject_approval_is_not_harvested(
    monkeypatch, owner, raise_on_read
):
    db, collected = _run(monkeypatch, owner, raise_on_read)
    assert collected == [], "an inactive subject's approved export was collected"
    assert all("generating" not in sql for sql, _ in db.executed), (
        "no 'generating' claim may be issued for an inactive subject"
    )


def test_active_subject_approval_is_harvested(monkeypatch):
    _db, collected = _run(
        monkeypatch, {"account_locked": 0, "deletion_status": "active"}
    )
    assert collected == [42]
