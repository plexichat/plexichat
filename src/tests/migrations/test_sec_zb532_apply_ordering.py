"""SEC-ZB532: single-migration apply resolves pending state under the lock."""

import pytest


@pytest.mark.migrations
class TestApplyPendingSnapshotUnderLock:
    """A pre-lock pending snapshot must never authorize a double apply."""

    _SOURCE = (
        "def up(db):\n"
        '    """Benign migration."""\n'
        '    db.execute("CREATE TABLE IF NOT EXISTS zb532_ok '
        '(id INTEGER PRIMARY KEY)")\n'
        "\n"
        "\n"
        "def down(db):\n"
        '    db.execute("DROP TABLE IF EXISTS zb532_ok")\n'
    )

    def test_version_applied_while_waiting_for_lock_is_not_executed(
        self, migration_manager, temp_migrations_dir, monkeypatch
    ):
        manager = migration_manager
        manager.migrations_dir = temp_migrations_dir
        (temp_migrations_dir / "090_zb532_double.py").write_text(self._SOURCE)
        tracker = manager.tracker
        tracker.ensure_table_exists()

        executed = []
        real_execute = manager._execute_migration

        def _spy(migration, *args, **kwargs):
            executed.append(migration.version)
            return real_execute(migration, *args, **kwargs)

        monkeypatch.setattr(manager, "_execute_migration", _spy)

        real_acquire = tracker.acquire_lock

        def _racing_acquire(*args, **kwargs):
            assert real_acquire(*args, **kwargs)
            # Simulate another worker applying 090 while this caller waits on
            # the lock. A manager that read pending before the lock still
            # holds the stale "090 is pending" decision here.
            tracker.record_migration_start("090", "double_apply", "checksum")
            tracker.record_migration_success("090", 1, None)
            return True

        monkeypatch.setattr(tracker, "acquire_lock", _racing_acquire)

        with pytest.raises(ValueError, match="not found in pending migrations"):
            manager.apply_migration("090")

        assert executed == []
        assert tracker.get_migration_status("090")["status"] == "completed"

    def test_normal_single_apply_still_succeeds(
        self, migration_manager, temp_migrations_dir
    ):
        manager = migration_manager
        manager.migrations_dir = temp_migrations_dir
        (temp_migrations_dir / "091_zb532_ok.py").write_text(self._SOURCE)
        tracker = manager.tracker
        tracker.ensure_table_exists()

        result = manager.apply_migration("091")

        assert result["success"] is True
        assert tracker.get_migration_status("091")["status"] == "completed"
