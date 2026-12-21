"""Two app instances starting against one database must serialize migrations.

The lock is the only thing standing between two workers booting at the same
time and both applying the same migration (double-apply). Existing coverage
either re-acquires the lock sequentially on one tracker or simulates the
sibling worker by monkeypatching ``acquire_lock``; neither pins that a second
*instance* (a distinct tracker/manager on the same database) is actually
refused while the first holds the lock, nor that the waiter re-reads the
history after acquiring and sees the migration as applied.

The failure side is pinned too: a migration that dies midway (after its DDL
partially ran) must leave exactly one history row in ``failed`` state and no
partial schema, so the next startup retries it instead of trusting a
half-applied version.
"""

import time

import pytest

from src.core.migrations.manager import MigrationManager


def _table_exists(db, name: str) -> bool:
    return bool(
        db.fetch_all(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?",
            (name,),
        )
    )


def _row_value(row, index: int, key: str):
    if isinstance(row, (list, tuple)):
        return row[index]
    return row[key]


_APPLIED_ONCE_SOURCE = """
def up(db):
    db.execute("CREATE TABLE concurrent_startup_probe (id INTEGER PRIMARY KEY)")


def down(db):
    db.execute("DROP TABLE IF EXISTS concurrent_startup_probe")
"""

_FAIL_ONCE_SOURCE = """
def up(db):
    db.execute("CREATE TABLE midway_probe (id INTEGER PRIMARY KEY)")
    db.execute("INSERT INTO midway_probe (id) VALUES (1)")
    gate = db.fetch_one(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'midway_gate'"
    )
    if not gate:
        raise RuntimeError("simulated mid-migration failure")


def down(db):
    db.execute("DROP TABLE IF EXISTS midway_probe")
"""


@pytest.mark.migrations
class TestConcurrentStartup:
    def test_second_instance_waits_and_then_sees_the_applied_version(
        self, migration_manager, temp_migrations_dir
    ):
        """A waiter cannot enter while the lock is held, and after acquiring it
        must observe the migration the winner already applied (no double-apply).
        """
        manager_a = migration_manager
        manager_a.migrations_dir = temp_migrations_dir
        manager_b = MigrationManager(manager_a.db)
        manager_b.migrations_dir = temp_migrations_dir

        (temp_migrations_dir / "092_concurrent_startup.py").write_text(
            _APPLIED_ONCE_SOURCE
        )

        tracker_a = manager_a.tracker
        tracker_b = manager_b.tracker
        tracker_a.ensure_table_exists()

        assert tracker_a.acquire_lock(timeout=5) is True
        try:
            pending = manager_a.get_pending_migrations()
            assert [m.version for m in pending] == ["092"]
            # What apply_migration does while holding the lock.
            manager_a._execute_migration(pending[0])

            # Instance B boots meanwhile: the lock must refuse it.
            started = time.monotonic()
            assert tracker_b.acquire_lock(timeout=1) is False
            assert time.monotonic() - started >= 0.5, (
                "the second instance returned immediately instead of waiting "
                "on the held lock"
            )
        finally:
            tracker_a.release_lock()

        # Once the winner is done, B acquires and must re-read the history:
        # 092 is already applied, so there is nothing left to apply.
        assert tracker_b.acquire_lock(timeout=5) is True
        try:
            assert "092" in tracker_b.get_applied_migrations()
            assert manager_b.get_pending_migrations() == []
            # The probe table exists exactly as the winner left it: a second
            # execution would have failed on "table already exists".
            assert _table_exists(manager_b.db, "concurrent_startup_probe")
            rows = manager_b.db.fetch_all(
                "SELECT status FROM migrations_history WHERE version = ?", ("092",)
            )
            assert len(rows) == 1
            assert _row_value(rows[0], 0, "status") == "completed"
        finally:
            tracker_b.release_lock()

    def test_failed_migration_midway_leaves_one_atomic_history_row(
        self, migration_manager, temp_migrations_dir
    ):
        """A mid-migration failure rolls back its DDL and leaves a single
        ``failed`` history row - never a partial ``running``/``completed``
        version - so the next startup retries it.
        """
        (temp_migrations_dir / "093_midway_failure.py").write_text(_FAIL_ONCE_SOURCE)
        manager = MigrationManager(migration_manager.db)
        manager.migrations_dir = temp_migrations_dir
        tracker = manager.tracker
        tracker.ensure_table_exists()

        with pytest.raises(RuntimeError, match="simulated mid-migration failure"):
            manager.apply_migration("093")

        # The partially executed DDL rolled back with the failure.
        assert not _table_exists(manager.db, "midway_probe")
        rows = manager.db.fetch_all(
            "SELECT status FROM migrations_history WHERE version = ?", ("093",)
        )
        assert len(rows) == 1, "failure left more than one history row for 093"
        assert _row_value(rows[0], 0, "status") == "failed"
        assert "093" not in tracker.get_applied_migrations()

        # The failed run released the lock, so the next instance can start.
        assert tracker.acquire_lock(timeout=1) is True
        tracker.release_lock()

        # Retrying the very same file (same checksum) after the transient
        # cause is gone succeeds and reuses the single history row.
        manager.db.execute("CREATE TABLE midway_gate (id INTEGER PRIMARY KEY)")
        result = manager.apply_migration("093")

        assert result["success"] is True
        assert _table_exists(manager.db, "midway_probe")
        rows = manager.db.fetch_all(
            "SELECT status FROM migrations_history WHERE version = ?", ("093",)
        )
        assert len(rows) == 1
        assert _row_value(rows[0], 0, "status") == "completed"
        assert "093" in tracker.get_applied_migrations()
