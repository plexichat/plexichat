"""Regression: account erasure must not scrub another subject's DSAR export.

``AccountReaper._purge_dsar_data`` feeds ``dsar_requests.storage_path`` to a
scrub whose legacy local fallback deletes the path verbatim. A row for the
purged user whose object name carries a different request id must not turn
one account's erasure into deletion of another subject's export.
"""

from __future__ import annotations

import pytest

from src.core.auth.reaper import AccountReaper


class _FakeDB:
    def __init__(self, rows):
        self._rows = rows
        self.executed = []

    def fetch_all(self, sql, params=()):
        if "dsar_requests" in sql:
            return self._rows
        return []

    def execute(self, sql, params=()):
        self.executed.append((sql, params))
        return None


class _RecordingManager:
    scrubbed = []

    def __init__(self, db):
        pass

    def _scrub_export_files(self, request):
        _RecordingManager.scrubbed.append(request.get("storage_path"))
        return True


@pytest.fixture
def scrubbed(monkeypatch):
    _RecordingManager.scrubbed = []
    monkeypatch.setattr("src.core.dsar.manager.DSARManager", _RecordingManager)
    return _RecordingManager.scrubbed


def _row(request_id, path, owner):
    return {
        "id": request_id,
        "user_id": owner,
        "storage_path": path,
        "storage_backend": "local",
    }


def test_erasure_refuses_path_bound_to_another_request(scrubbed):
    owner = 930000000000000001
    victim = 930000000000000002
    path = f"dsar/2026/11/dsar_{victim}.json"
    db = _FakeDB([_row(owner, path, owner)])

    unswept = AccountReaper(db)._purge_dsar_data(owner)

    assert scrubbed == [], "another subject's export must not be scrubbed"
    assert unswept == [path], "the unsafe path must be reported for an operator"


def test_erasure_still_scrubs_its_own_export(scrubbed):
    owner = 930000000000000003
    path = f"dsar/2026/11/dsar_{owner}.json"
    db = _FakeDB([_row(owner, path, owner)])

    unswept = AccountReaper(db)._purge_dsar_data(owner)

    assert scrubbed == [path], "the account's own export must still be scrubbed"
    assert unswept == []
