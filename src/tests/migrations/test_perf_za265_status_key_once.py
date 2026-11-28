"""PERF: the DB-scoped migration status cache key is derived once per manager.

``_migration_status_cache_key`` parses ``db.config`` and resolves the sqlite
path on every call. It is the ``@cached`` key_builder for
``get_migration_status`` (invoked on cache hits too) and is also used in the
integrity-verdict stamp, so one admin status request re-derived the same
request-invariant string repeatedly. ``_memoized_status_cache_key`` now
memoizes it on the manager instance; the key value, per-database isolation
(M8) and the ``migration_status:*`` invalidation prefix are unchanged.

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

from src.core.migrations import manager as manager_module
from src.core.migrations.manager import MigrationManager

pytestmark = [pytest.mark.unit, pytest.mark.migrations]


class _CountingDB:
    """DB stub that records SQL and returns stable rows (mirrors sibling test)."""

    type = "sqlite"

    def __init__(self, path):
        self.config = {"type": "sqlite", "path": str(path)}
        self.queries = []

    def fetch_all(self, sql, params=None):
        self.queries.append(" ".join(sql.split()))
        if "WHERE status = ?" in sql:
            return [("001",)]
        if "migrations_history" in sql:
            return [
                {
                    "version": "001",
                    "status": "completed",
                    "checksum": "aaa",
                    "applied_at": "2026-01-01 00:00:00",
                }
            ]
        return []

    def execute(self, *args, **kwargs):
        return None

    def fetch_last_insert_id(self):
        return 1


def _manager(tmp_path, name="za265.db"):
    db = _CountingDB(tmp_path / name)
    manager = MigrationManager(db)
    manager.migrations_dir = tmp_path / "migrations"
    manager.migrations_dir.mkdir(parents=True, exist_ok=True)
    return manager


def test_status_key_derived_once_across_calls(monkeypatch, tmp_path):
    """One manager must derive the request-invariant key at most once."""
    real = manager_module._migration_status_cache_key
    calls = []

    def counting(m):
        calls.append(1)
        return real(m)

    monkeypatch.setattr(manager_module, "_migration_status_cache_key", counting)

    manager = _manager(tmp_path)
    expected = real(manager)
    assert calls == []

    # The @cached key_builder runs on every call, even cache hits.
    for _ in range(3):
        manager.get_migration_status()
    # The integrity stamp is the other per-request consumer of the key.
    manager_module._memoized_status_cache_key(manager)
    manager_module._memoized_status_cache_key(manager)

    assert len(calls) == 1, "request-invariant status key re-derived per call"
    assert manager._status_cache_key == expected


def test_status_key_value_unchanged_and_instance_scoped(tmp_path):
    """Hoisting must not change the key string or leak it across managers."""
    manager = _manager(tmp_path)
    pure = manager_module._migration_status_cache_key(manager)
    memo = manager_module._memoized_status_cache_key(manager)
    assert memo == pure
    assert memo.startswith("migration_status:")
    assert memo == manager_module._memoized_status_cache_key(manager)

    other = _manager(tmp_path, "other.db")
    assert manager_module._memoized_status_cache_key(other) != memo


def test_status_output_scalars_unchanged(tmp_path):
    """Hoisting the derivation must leave the status payload scalars intact."""
    manager = _manager(tmp_path)
    status = MigrationManager.get_migration_status.__wrapped__(manager)

    assert status["applied_count"] == 1
    assert status["applied_migrations"] == ["001"]
    assert status["failed_count"] == 0
    assert status["failed_migrations"] == []
    assert status["pending_count"] == 0
    assert status["pending_migrations"] == []
    assert len(status["all_records"]) == 1
