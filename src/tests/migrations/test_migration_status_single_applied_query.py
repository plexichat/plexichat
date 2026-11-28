"""Migration status reads the applied-version list once per assembly.

``MigrationManager.get_migration_status`` used to call
``get_applied_migrations`` directly and then again inside
``get_pending_migrations``. On a cache miss that issued the same
``SELECT version FROM migrations_history WHERE status = ?`` twice for one
admin status request. The status assembly now forwards the already-fetched
list, so one request pays one read and the response is unchanged.

Scalar assertions only: no network, no DOM, no deep diff.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src"))

import src.utils.common_utils.utils.logger as _clog
for _name in ("debug", "info", "warning", "error", "critical"):
    setattr(_clog, _name, lambda *a, **k: None)

from src.core.migrations.manager import MigrationManager

pytestmark = [pytest.mark.unit]

APPLIED_SQL = (
    "SELECT version FROM migrations_history WHERE status = ? ORDER BY version"
)
RECORDS_SQL = "SELECT * FROM migrations_history ORDER BY applied_at ASC"


class _CountingDB:
    """DB stub that records every SQL string and returns stable rows."""

    type = "sqlite"

    def __init__(self, path):
        self.config = {"type": "sqlite", "path": str(path)}
        self.queries = []

    def fetch_all(self, sql, params=None):
        self.queries.append(" ".join(sql.split()))
        if "WHERE status = ?" in sql:
            return [("001",), ("002",)]
        if "migrations_history" in sql:
            return [
                {
                    "version": "001",
                    "status": "completed",
                    "checksum": "aaa",
                    "applied_at": "2026-01-01 00:00:00",
                },
                {
                    "version": "002",
                    "status": "completed",
                    "checksum": "bbb",
                    "applied_at": "2026-01-02 00:00:00",
                },
            ]
        return []

    def execute(self, *args, **kwargs):
        return None

    def fetch_last_insert_id(self):
        return 1


def _fresh_manager(tmp_path):
    db = _CountingDB(tmp_path / "status.db")
    return MigrationManager(db), db


def test_status_issues_applied_query_exactly_once(tmp_path):
    """One status assembly must not re-read the same applied-version list."""
    manager, db = _fresh_manager(tmp_path)
    # Bypass the 15s @cached wrapper so the assembly itself is measured.
    MigrationManager.get_migration_status.__wrapped__(manager)

    assert db.queries.count(APPLIED_SQL) == 1
    assert db.queries.count(RECORDS_SQL) == 1


def test_status_output_unchanged_by_single_read(tmp_path):
    """Hoisting the duplicate read must preserve the response scalars."""
    manager, db = _fresh_manager(tmp_path)
    status = MigrationManager.get_migration_status.__wrapped__(manager)

    assert status["applied_count"] == 2
    assert status["applied_migrations"] == ["001", "002"]
    assert status["failed_count"] == 0
    assert status["failed_migrations"] == []
    assert isinstance(status["pending_count"], int)
    assert isinstance(status["pending_migrations"], list)
    assert len(status["all_records"]) == 2


def test_get_pending_migrations_still_reads_when_not_supplied(tmp_path):
    """Direct callers keep the original fresh-read behaviour (scalar guard)."""
    manager, db = _fresh_manager(tmp_path)
    before = len(db.queries)
    manager.get_pending_migrations()
    assert db.queries[before:].count(APPLIED_SQL) == 1
