"""A migration's schema change and its history row must commit together.

A worker that dies between the migration's DDL commit and the history
update used to leave the schema applied while the version still read
``running``/``failed`` - i.e. pending. The next worker to take the
migration lock re-applied a non-idempotent migration (``up()`` ran twice,
usually failing on "already exists" and wedging startup).

The mirror case is rollback: ``down()`` committed and the history row was
updated afterwards, so a crash in between left the schema rolled back while
the version still read ``completed`` and every later startup skipped it.

Both directions now record their outcome inside the migration's own
transaction, so a failure rolls the DDL back with it.
"""

import pytest

from src.core.migrations.manager import MigrationManager

_APPLY_SOURCE = """
def up(db):
    db.execute("CREATE TABLE atomic_apply_probe (id INTEGER PRIMARY KEY)")


def down(db):
    db.execute("DROP TABLE IF EXISTS atomic_apply_probe")
"""

_ROLLBACK_SOURCE = """
def up(db):
    db.execute("CREATE TABLE atomic_rollback_probe (id INTEGER PRIMARY KEY)")


def down(db):
    db.execute("DROP TABLE IF EXISTS atomic_rollback_probe")
"""


def _table_exists(db, name: str) -> bool:
    return bool(
        db.fetch_all(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
            (name,),
        )
    )


def _manager(manager, migrations_dir) -> MigrationManager:
    manager = MigrationManager(manager.db)
    manager.migrations_dir = migrations_dir
    return manager


@pytest.mark.migrations
class TestMigrationHistoryAtomicity:
    def test_apply_history_write_failure_rolls_the_schema_back(
        self, migration_manager, temp_migrations_dir, monkeypatch
    ):
        (temp_migrations_dir / "097_atomic_apply.py").write_text(_APPLY_SOURCE)
        manager = _manager(migration_manager, temp_migrations_dir)
        tracker = manager.tracker

        real_record = tracker.record_migration_success

        def _lost_history_write(*args, **kwargs):
            raise RuntimeError("simulated history write failure")

        monkeypatch.setattr(tracker, "record_migration_success", _lost_history_write)

        with pytest.raises(RuntimeError, match="simulated history write failure"):
            manager.apply_migration("097")

        assert not _table_exists(manager.db, "atomic_apply_probe"), (
            "the schema change committed even though its history row did not; "
            "the next worker would re-apply it"
        )
        assert tracker.get_migration_status("097")["status"] == "failed"

        # The retry must succeed: the rolled-back DDL is gone, so up() can run
        # again instead of failing on an already-created table.
        monkeypatch.setattr(tracker, "record_migration_success", real_record)
        result = manager.apply_migration("097")
        assert result["success"] is True
        assert _table_exists(manager.db, "atomic_apply_probe")
        assert tracker.get_migration_status("097")["status"] == "completed"

    def test_rollback_history_write_failure_keeps_the_schema(
        self, migration_manager, temp_migrations_dir, monkeypatch
    ):
        (temp_migrations_dir / "096_atomic_rollback.py").write_text(_ROLLBACK_SOURCE)
        manager = _manager(migration_manager, temp_migrations_dir)
        tracker = manager.tracker

        assert manager.apply_migration("096")["success"] is True
        assert _table_exists(manager.db, "atomic_rollback_probe")

        real_record = tracker.record_rollback

        def _lost_history_write(*args, **kwargs):
            raise RuntimeError("simulated history write failure")

        monkeypatch.setattr(tracker, "record_rollback", _lost_history_write)

        with pytest.raises(RuntimeError, match="simulated history write failure"):
            manager.rollback_migration("096")

        assert _table_exists(manager.db, "atomic_rollback_probe"), (
            "down() committed even though the history row still says completed; "
            "startup would now skip a missing schema"
        )
        assert tracker.get_migration_status("096")["status"] == "completed"

        monkeypatch.setattr(tracker, "record_rollback", real_record)
        result = manager.rollback_migration("096")
        assert result["success"] is True
        assert not _table_exists(manager.db, "atomic_rollback_probe")
        assert tracker.get_migration_status("096")["status"] == "rolled_back"
