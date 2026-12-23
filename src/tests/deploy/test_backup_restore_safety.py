"""Operator-safety invariants for the restic database restore path.

``backup.sh restore-db`` overwrites live PostgreSQL state. These tests drive
the real script with stub ``restic``/``psql`` binaries to pin the contract:
no restore without explicit confirmation, the snapshot dump is fully staged
and validated (gzip integrity, pg_dump format, size cap) before ``psql`` is
invoked, and the applied dump runs in one transaction with an audit line for
both outcomes.
"""

from __future__ import annotations

import gzip
import shlex
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[3]
BACKUP_SH = REPO_ROOT / "docker" / "backup" / "scripts" / "backup.sh"

DUMP = (
    "--\n"
    "-- PostgreSQL database dump\n"
    "--\n\n"
    "CREATE TABLE probe (id integer);\n"
    "INSERT INTO probe VALUES (1);\n"
    "\n"
    "-- PostgreSQL database dump complete\n"
    "--\n"
)


class _Harness:
    def __init__(self, tmp_path: Path, dump: bytes, psql_exit: int = 0) -> None:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        self.dump_path = tmp_path / "snapshot.sql.gz"
        self.dump_path.write_bytes(dump)
        self.psql_log = tmp_path / "psql.log"
        self.psql_stdin = tmp_path / "psql-stdin.sql"
        restic = bin_dir / "restic"
        restic.write_text(
            "#!/bin/bash\n"
            '[ "$1" = dump ] || exit 9\n'
            f"cat {shlex.quote(str(self.dump_path))}\n",
            encoding="utf-8",
        )
        psql = bin_dir / "psql"
        psql.write_text(
            "#!/bin/bash\n"
            f"printf '%s\\n' \"$*\" > {shlex.quote(str(self.psql_log))}\n"
            f"cat > {shlex.quote(str(self.psql_stdin))}\n"
            f"exit {psql_exit}\n",
            encoding="utf-8",
        )
        for stub in (restic, psql):
            stub.chmod(0o755)
        self.env = {
            "PATH": f"{bin_dir}:/usr/local/bin:/usr/bin:/bin",
            "HOME": str(tmp_path),
            "RESTIC_PASSWORD": "probe",
            "POSTGRES_PASSWORD": "probe",
            "POSTGRES_USER": "probe",
            "POSTGRES_DBNAME": "probe",
        }

    def run(self, **extra_env: str) -> subprocess.CompletedProcess[str]:
        self.env.update(extra_env)
        return subprocess.run(
            ["bash", str(BACKUP_SH), "restore-db", "latest"],
            capture_output=True,
            text=True,
            env=self.env,
            timeout=120,
            check=False,
        )


def _gzip(data: bytes) -> bytes:
    return gzip.compress(data)


def _output(result: subprocess.CompletedProcess[str]) -> str:
    return result.stdout + result.stderr


def test_restore_db_refuses_without_confirmation(tmp_path: Path) -> None:
    harness = _Harness(tmp_path, _gzip(DUMP.encode()))
    result = harness.run()
    assert result.returncode != 0
    assert "Refusing to restore" in _output(result)
    assert not harness.psql_log.exists(), "psql ran without operator confirmation"


def test_restore_db_rejects_truncated_gzip_before_psql(tmp_path: Path) -> None:
    harness = _Harness(tmp_path, _gzip(DUMP.encode())[:20])
    result = harness.run(RESTORE_CONFIRM="yes")
    assert result.returncode != 0
    assert "not a valid gzip stream" in _output(result)
    assert not harness.psql_log.exists(), "psql ran on a truncated dump"


def test_restore_db_rejects_non_pg_dump_before_psql(tmp_path: Path) -> None:
    harness = _Harness(tmp_path, _gzip(b"CREATE TABLE probe (id integer);\n"))
    result = harness.run(RESTORE_CONFIRM="yes")
    assert result.returncode != 0
    assert "not a complete PostgreSQL dump" in _output(result)
    assert not harness.psql_log.exists()


def test_restore_db_rejects_truncated_sql_before_psql(tmp_path: Path) -> None:
    """A gzip stream can be valid while the SQL payload is cut short."""
    cut = DUMP.replace("-- PostgreSQL database dump complete", "")
    harness = _Harness(tmp_path, _gzip(cut.encode()))
    result = harness.run(RESTORE_CONFIRM="yes")
    assert result.returncode != 0
    assert "not a complete PostgreSQL dump" in _output(result)
    assert not harness.psql_log.exists()


def test_restore_db_enforces_decompressed_size_cap(tmp_path: Path) -> None:
    harness = _Harness(tmp_path, _gzip(DUMP.encode()))
    result = harness.run(
        RESTORE_CONFIRM="yes", BACKUP_RESTORE_MAX_BYTES=str(len(DUMP) - 1)
    )
    assert result.returncode != 0
    assert "BACKUP_RESTORE_MAX_BYTES" in _output(result)
    assert not harness.psql_log.exists()


def test_restore_db_applies_validated_dump_in_one_transaction(
    tmp_path: Path,
) -> None:
    audit_log = tmp_path / "audit.log"
    harness = _Harness(tmp_path, _gzip(DUMP.encode()))
    result = harness.run(
        RESTORE_CONFIRM="yes",
        BACKUP_AUDIT_LOG=str(audit_log),
        RESTORE_OPERATOR="probe-operator",
    )
    assert result.returncode == 0, _output(result)
    argv = harness.psql_log.read_text(encoding="utf-8")
    assert "--single-transaction" in argv
    assert "ON_ERROR_STOP=1" in argv
    assert harness.psql_stdin.read_text(encoding="utf-8") == DUMP
    output = _output(result)
    assert "AUDIT database-restore result=started" in output
    assert "AUDIT database-restore result=success" in output
    audit = audit_log.read_text(encoding="utf-8")
    assert "operator=probe-operator" in audit
    assert "result=success" in audit


def test_restore_db_reports_failure_after_rollback(tmp_path: Path) -> None:
    harness = _Harness(tmp_path, _gzip(DUMP.encode()), psql_exit=1)
    result = harness.run(RESTORE_CONFIRM="yes")
    assert result.returncode != 0
    output = _output(result)
    assert "AUDIT database-restore result=failed" in output
    assert "transaction was rolled back" in output


def test_backup_stages_db_dump_with_private_permissions(tmp_path: Path) -> None:
    """The staging dump holds the whole database: dir 0700, file 0600."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    staging = tmp_path / "staging"
    recorded = tmp_path / "modes.txt"
    pg_dump = bin_dir / "pg_dump"
    pg_dump.write_text(
        "#!/bin/bash\nprintf -- '-- PostgreSQL database dump\\nCREATE TABLE probe (id integer);\\n'\n",
        encoding="utf-8",
    )
    restic = bin_dir / "restic"
    restic.write_text(
        "#!/bin/bash\n"
        'case "$1" in\n'
        f"  backup) {{ stat -c '%a' \"$BACKUP_DB_DUMP_PATH\"; stat -c '%a' \"$BACKUP_DB_DUMP_PATH/plexichat.sql.gz\"; }} > {shlex.quote(str(recorded))} ;;\n"
        "  *) exit 0 ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    for stub in (pg_dump, restic):
        stub.chmod(0o755)

    marker = Path("/tmp/.last_successful_backup")
    previous = marker.read_bytes() if marker.exists() else None
    env = {
        "PATH": f"{bin_dir}:/usr/local/bin:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "RESTIC_PASSWORD": "probe",
        "POSTGRES_PASSWORD": "probe",
        "POSTGRES_USER": "probe",
        "POSTGRES_DBNAME": "probe",
        "BACKUP_DB_DUMP_PATH": str(staging / "db"),
        "BACKUP_INCLUDE_DB": "true",
        "BACKUP_INCLUDE_HOME": "false",
        "BACKUP_INCLUDE_MEDIA": "false",
    }
    try:
        result = subprocess.run(
            ["bash", str(BACKUP_SH), "run"],
            capture_output=True,
            text=True,
            env=env,
            timeout=120,
            check=False,
        )
    finally:
        if previous is None:
            marker.unlink(missing_ok=True)
        else:
            marker.write_bytes(previous)

    assert result.returncode == 0, _output(result)
    assert recorded.read_text(encoding="utf-8").split() == ["700", "600"]
