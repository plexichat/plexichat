"""Fresh-database upgrade, migration idempotency, and version contiguity.

Version 031 used to have no migration file: the custom-status work that once
lived there was folded into 032 and older migrations were pruned away. A fresh
database then had pending versions ``[030, 032]`` and
``validate_migration_order`` refused the gap -- 031 was neither pending nor
applied -- so every new install failed to migrate while long-lived databases
stayed green on their historical 031 row. ``031_custom_status_bridge.py`` is a
schema-less bridge that makes the committed series contiguous again.

These tests pin the invariants around that failure:

* the committed version numbers are contiguous and validate from an empty
  history (the fresh-install path),
* the 031 bridge changes no schema,
* a brand-new database applies the whole chain, records each version exactly
  once with its file checksum, and re-running it applies nothing (idempotency),
* a database stopped before the bridge upgrades cleanly over it and keeps its
  user data.
"""

import contextlib
import copy
import hashlib
import importlib.util
import re
from pathlib import Path

import pytest

from src.core.migrations import run_migrations
from src.core.migrations.manager import MigrationManager
from src.core.migrations.validator import (
    get_migration_files,
    validate_migration_order,
)

MIGRATIONS_DIR = (
    Path(__file__).resolve().parents[2] / "core" / "migrations" / "migrations"
)

BRIDGE_VERSION = "031"
BRIDGE_FILE = "031_custom_status_bridge.py"

# A fresh test database is one short-lived pool, not a production server:
# keep the per-connection page cache/mmap small like the shared test fixtures.
_POOL_CONFIG = {
    "min_connections": 1,
    "max_connections": 2,
    "cache_size_kb": -1024,
    "mmap_size": 1048576,
}

pytestmark = [pytest.mark.migrations]


def _committed_versions() -> list[int]:
    """Every numeric migration version present in the committed directory."""
    return sorted(
        int(match.group(1))
        for path in MIGRATIONS_DIR.glob("*.py")
        if (match := re.match(r"^(\d+)_", path.name))
    )


def _padded_versions() -> list[str]:
    return [f"{version:03d}" for version in _committed_versions()]


def _file_by_version() -> dict[str, Path]:
    return {
        version: Path(path)
        for version, path in get_migration_files(str(MIGRATIONS_DIR))
    }


@contextlib.contextmanager
def _sqlite_database_at(path: Path):
    """Bind the process Database singleton to ``path`` for the body.

    ``Database`` is a singleton, so a fresh empty database needs the current
    config swapped, the singleton reset, and both restored afterwards. The
    restore mirrors the shared ``db`` fixture: put the old config dict back and
    drop the instance so the next test re-initialises from its own config.
    """
    from src.core.database import Database
    from utils.config import _config_instance as config_loader

    old_database = copy.deepcopy(config_loader.config.get("database"))
    config_loader.config["database"] = {
        "type": "sqlite",
        "path": str(path),
        "connection_pool": dict(_POOL_CONFIG),
    }
    config_loader._invalidate_cache()
    Database.reset()
    database = Database()
    database.connect()
    try:
        yield database
    finally:
        try:
            database.close()
        finally:
            Database.reset()
            if old_database is not None:
                config_loader.config["database"] = old_database
                config_loader._invalidate_cache()


def _completed_history(database) -> list[tuple[str, str, str]]:
    """(version, status, checksum) for every history row, ordered by version."""
    records = MigrationManager(database).tracker.get_all_migration_records()
    return [
        (record["version"], record["status"], record["checksum"]) for record in records
    ]


def _schema_snapshot(database) -> list[tuple]:
    rows = database.fetch_all(
        "SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name"
    )
    return [(row["type"], row["name"], row["tbl_name"], row["sql"]) for row in rows]


def _load_bridge():
    path = MIGRATIONS_DIR / BRIDGE_FILE
    spec = importlib.util.spec_from_file_location(
        "migration_031_custom_status_bridge_test", path
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------
# Version contiguity
# ---------------------------------------------------------------------------


def test_committed_versions_are_contiguous():
    versions = _committed_versions()
    assert versions, f"no migration files discovered under {MIGRATIONS_DIR}"

    missing = sorted(set(range(versions[0], versions[-1] + 1)) - set(versions))

    assert not missing, (
        f"migration versions missing from the committed series: {missing}. "
        "Add a bridge migration (see 031_custom_status_bridge.py) rather than "
        "pruning a number out of the middle: a fresh database cannot migrate "
        "over the gap."
    )


def test_committed_series_validates_from_an_empty_history():
    """The exact fresh-install path that failed when 031 was pruned away."""
    assert validate_migration_order(_padded_versions(), []) is True


def test_bridge_is_discovered_at_version_031():
    files = _file_by_version()

    assert BRIDGE_VERSION in files
    assert files[BRIDGE_VERSION].name == BRIDGE_FILE


def test_bridge_fills_the_gap_a_fresh_database_used_to_hit():
    # Historical failure state: 031 pruned, nothing applied yet.
    with pytest.raises(ValueError, match="Gap in pending migration version sequence"):
        validate_migration_order(["030", "032"], [])

    # With the bridge committed the same tail is contiguous again.
    assert validate_migration_order(["030", "031", "032"], []) is True


# ---------------------------------------------------------------------------
# The 031 bridge is schema-less
# ---------------------------------------------------------------------------


def test_031_bridge_changes_no_schema(db):
    module = _load_bridge()
    before = _schema_snapshot(db)

    module.up(db)
    module.down(db)

    assert _schema_snapshot(db) == before


# ---------------------------------------------------------------------------
# Fresh-database upgrade path
# ---------------------------------------------------------------------------


def test_fresh_database_applies_the_whole_committed_series(tmp_path):
    versions = _padded_versions()
    files = _file_by_version()

    with _sqlite_database_at(tmp_path / "fresh.db") as database:
        result = run_migrations(database)

        assert result["success"] is True
        assert result["failed_count"] == 0
        assert result["applied_count"] == len(versions)

        manager = MigrationManager(database)
        applied = manager.tracker.get_applied_migrations()
        assert applied == versions
        assert manager.get_pending_migrations() == []

        # One completed row per version, with the checksum of the file that
        # actually ran -- no duplicate history entries for a fresh install.
        history = _completed_history(database)
        assert [version for version, _, _ in history] == versions
        assert all(status == "completed" for _, status, _ in history)
        for version, _, checksum in history:
            expected = hashlib.sha256(files[version].read_bytes()).hexdigest()
            assert checksum == expected, f"checksum drift for migration {version}"

        assert manager.validate_migration_integrity()["valid"] is True


def test_reapplying_the_chain_is_a_noop(tmp_path):
    with _sqlite_database_at(tmp_path / "idempotent.db") as database:
        first = run_migrations(database)
        assert first["success"] is True
        history_before = _completed_history(database)

        second = run_migrations(database)

        assert second["success"] is True
        assert second["failed_count"] == 0
        assert second["applied_count"] == 0
        assert second["migrations"] == []
        # No new rows, no status flips, no re-execution.
        assert _completed_history(database) == history_before

        manager = MigrationManager(database)
        assert manager.tracker.get_applied_migrations() == _padded_versions()
        # A recorded migration cannot be applied again through the
        # single-migration path either: it is no longer pending.
        with pytest.raises(ValueError, match="not found in pending migrations"):
            manager.apply_migration(BRIDGE_VERSION)


def test_database_stopped_before_the_bridge_upgrades_over_it(tmp_path):
    with _sqlite_database_at(tmp_path / "upgrade.db") as database:
        assert run_migrations(database)["success"] is True
        manager = MigrationManager(database)

        # Simulate a long-lived install that stopped at 030: the pruned series
        # had no 031 file at all and the 032 column did not exist yet.
        database.execute("DELETE FROM migrations_history WHERE version >= ?", ("031",))
        database.execute("ALTER TABLE pres_custom_status DROP COLUMN emoji")
        database.execute(
            "INSERT INTO pres_custom_status (user_id, text, expires_at, created_at) "
            "VALUES (?, ?, NULL, 1)",
            (424242, "kept across the upgrade"),
        )

        result = run_migrations(database)

        assert result["success"] is True
        # Every committed migration from the bridge onward must replay; the
        # expected list is derived from the series so a newly added migration
        # is covered instead of silently ignored by a stale hardcoded tail.
        assert [entry["version"] for entry in result["migrations"]] == [
            version for version in _padded_versions() if version >= BRIDGE_VERSION
        ]
        assert manager.tracker.get_applied_migrations() == _padded_versions()

        # The bridge was recorded even though it changed nothing...
        bridge_rows = [
            record
            for record in manager.tracker.get_all_migration_records()
            if record["version"] == BRIDGE_VERSION
        ]
        assert len(bridge_rows) == 1
        assert bridge_rows[0]["status"] == "completed"

        # ...and 032 restored the column without touching the existing row.
        row = database.fetch_one(
            "SELECT text, emoji FROM pres_custom_status WHERE user_id = ?",
            (424242,),
        )
        assert row["text"] == "kept across the upgrade"
        assert row["emoji"] is None
