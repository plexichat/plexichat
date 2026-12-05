"""SQLite runtime artifacts must be private, not umask-derived.

The on-disk database holds password hashes, session/TOTP secrets, tokens and
private messages. On first boot the engine creates it with a plain
``sqlite3.connect(path)`` and a plain ``os.makedirs``; under the common umask
022 that produces a world-readable 0644 database inside a 0755 directory, and
SQLite's WAL/SHM sidecars inherit the same umask. A local user can then read
every secret in the deployment.

This test drives the real connection factory under a known permissive umask
and checks both the database file and the directory that also holds its WAL
sidecars. It fails on the pre-fix code (0644 file / 0755 dir).
"""

import os
import sqlite3
import stat

import pytest

from src.core.database.engines.sqlite import SqliteEngine

pytestmark = [pytest.mark.security, pytest.mark.unit]


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_sqlite_runtime_files_are_private_under_permissive_umask(tmp_path):
    db_path = tmp_path / "nested" / "data" / "plexichat.db"
    engine = SqliteEngine({"type": "sqlite", "path": str(db_path)})

    old_umask = os.umask(0o022)
    try:
        conn = engine._create_single_connection()
        try:
            # Force WAL/SHM sidecar creation so this exercises the directory
            # that actually stores SQLite's unencrypted write-ahead log.
            conn.execute("CREATE TABLE perm_probe (value TEXT)")
        finally:
            conn.close()
    finally:
        os.umask(old_umask)

    assert db_path.is_file(), "connection factory did not create the DB file"
    db_mode = stat.S_IMODE(db_path.stat().st_mode)
    assert db_mode == 0o600, f"DB file is not private: {oct(db_mode)}"

    parent = db_path.parent
    dir_mode = stat.S_IMODE(parent.stat().st_mode)
    assert dir_mode == 0o700, f"DB/WAL directory is not private: {oct(dir_mode)}"


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_existing_permissive_db_and_wal_sidecars_are_tightened(tmp_path):
    """An already-world-readable DB and its WAL sidecars must be locked down."""
    db_path = tmp_path / "legacy.db"
    sqlite3.connect(str(db_path)).close()
    os.chmod(db_path, 0o644)
    # Existing operator/system directories are deliberately left untouched.
    os.chmod(tmp_path, 0o755)

    engine = SqliteEngine({"type": "sqlite", "path": str(db_path)})
    conn = engine._create_single_connection()
    try:
        conn.execute("CREATE TABLE perm_probe (value TEXT)")
        for suffix in ("-wal", "-shm"):
            sidecar = tmp_path / f"legacy.db{suffix}"
            assert sidecar.exists(), f"missing WAL sidecar {sidecar.name}"
            mode = stat.S_IMODE(sidecar.stat().st_mode)
            assert mode == 0o600, f"WAL sidecar {sidecar.name} is public: {oct(mode)}"
    finally:
        conn.close()

    assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
