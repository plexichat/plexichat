"""A zero/malformed DSAR export expiry must not grant a permanent download.

The download gate used ``if expires_at and expires_at < int(time())``.  A
falsy-but-corrupt expiry (``0``, ``"0"``, ``""``) skipped the retention gate
entirely, so the export file -- a full personal-data bundle -- stayed
downloadable forever.  Only a genuine ``None`` is the documented "no expiry"
sentinel.
"""

import time

import pytest

from src.core.dsar.manager import DSARManager


class _RowDB:
    """Minimal DB double serving one fixed ``dsar_requests`` row."""

    def __init__(self, row):
        self.row = row

    def fetch_one(self, sql, params=()):
        return dict(self.row) if self.row else None

    def execute(self, sql, params=()):
        return None


def _row(expires_at):
    return {
        "id": 1,
        "user_id": 42,
        "status": "ready",
        "requested_at": int(time.time()) - 10,
        "completed_at": int(time.time()) - 5,
        "expires_at": expires_at,
        "format": "json",
        "storage_backend": "db",
        "storage_path": "dsar/42/1.json",
        "checksum": "abc",
        "file_size_bytes": 10,
    }


@pytest.fixture
def _manager(monkeypatch):
    def _make(expires_at):
        mgr = DSARManager(_RowDB(_row(expires_at)))
        monkeypatch.setattr(mgr, "_scrub_export_files", lambda request: None)
        monkeypatch.setattr(mgr, "_invalidate_cache", lambda pattern: None)
        return mgr

    return _make


@pytest.mark.parametrize("bad_expiry", [0, "0", ""])
def test_falsy_export_expiry_denies_download(_manager, bad_expiry):
    assert _manager(bad_expiry).get_export_file(1, 42) is None


@pytest.mark.parametrize("bad_expiry", [0, "0", "", "garbage", -1, 1.5])
def test_export_expired_fails_closed_on_bad_expiry(bad_expiry):
    from src.core.dsar.manager import export_expired

    assert export_expired(bad_expiry, int(time.time())) is True


def test_none_expiry_still_grants_permanent_download(_manager):
    result = _manager(None).get_export_file(1, 42)
    assert result is not None and result["storage_path"] == "dsar/42/1.json"


def test_future_expiry_still_grants_download(_manager):
    result = _manager(int(time.time()) + 60).get_export_file(1, 42)
    assert result is not None and result["storage_path"] == "dsar/42/1.json"
