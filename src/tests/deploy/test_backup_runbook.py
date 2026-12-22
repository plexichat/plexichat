"""Static parity checks between the backup/restore docs and the backup scripts.

The runbook is what an operator follows during an incident: a ``backup.sh``
command that no longer exists, a snapshot path that drifted from
``common.sh``, or a restore without a target directory turns a recovery into
a second outage. These checks read text only and are cheap to run.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
BACKUP_SH = REPO_ROOT / "docker" / "backup" / "scripts" / "backup.sh"
COMMON_SH = REPO_ROOT / "docker" / "backup" / "scripts" / "common.sh"
COMPOSE = REPO_ROOT / "docker" / "docker-compose.yml"
RUNBOOK = REPO_ROOT / "docs" / "deployment" / "disaster-recovery.md"
CLI_MAIN = REPO_ROOT / "src" / "cli" / "main.py"

# Docs whose backup snippets are expected to stay runnable.
BACKUP_DOCS = [
    RUNBOOK,
    REPO_ROOT / "README.md",
    REPO_ROOT / "docker" / "README.md",
    REPO_ROOT / "docs" / "admin" / "operations.md",
    REPO_ROOT / "docs" / "keyrings.md",
    REPO_ROOT / "docs" / "deployment" / "docker" / "architecture.md",
    REPO_ROOT / "docs" / "deployment" / "docker" / "development-workflow.md",
    REPO_ROOT / "docs" / "deployment" / "docker" / "production-setup.md",
    REPO_ROOT / "docs" / "deployment" / "docker" / "troubleshooting.md",
]

BACKUP_CALL_RE = re.compile(r"/scripts/backup\.sh\s+([a-z-]+)")
MOUNT_RE = re.compile(r"(?:-v|--volume)\s+([^\s:]+):([^\s]+)")
TABLE_CREATE_RE = re.compile(
    r"\bCREATE TABLE(?: IF NOT EXISTS)?\s+([a-z_][a-z0-9_]*)", re.IGNORECASE
)
TABLE_QUERY_RE = re.compile(r"\bFROM\s+([a-z_][a-z0-9_]*)")
# The runbook assumes the default Compose project name (plexichat-backup-1, ...).
COMPOSE_PROJECT_NAME = "plexichat"


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _implemented_commands() -> set[str]:
    """Commands implemented by backup.sh, taken from its case labels."""
    commands: set[str] = set()
    for match in re.finditer(r"(?m)^  ([a-z][a-z| -]*)\)\s*$", _read(BACKUP_SH)):
        commands.update(part.strip() for part in match.group(1).split("|"))
    return commands


def test_documented_backup_commands_exist() -> None:
    commands = _implemented_commands()
    assert {
        "run",
        "list",
        "restore",
        "restore-files",
        "restore-db",
        "stats",
        "check",
        "unlock",
    } <= commands

    referenced: dict[str, list[str]] = {}
    for doc in BACKUP_DOCS:
        for command in BACKUP_CALL_RE.findall(_read(doc)):
            referenced.setdefault(command, []).append(str(doc.relative_to(REPO_ROOT)))
    assert referenced, "no backup.sh commands found in the backup docs"
    unknown = {
        command: docs for command, docs in referenced.items() if command not in commands
    }
    assert not unknown, (
        f"docs reference commands not implemented by backup.sh: {unknown}"
    )


def test_restore_commands_pass_a_target_directory() -> None:
    """Every documented restore names the directory it restores into."""
    for doc in BACKUP_DOCS:
        for line in _read(doc).splitlines():
            match = re.search(r"/scripts/backup\.sh\s+restore(?:-files)?\s+(.*)", line)
            if not match:
                continue
            args = shlex.split(match.group(1).rstrip("\\"))
            assert len(args) >= 2 and not args[1].startswith("-"), (
                f"{doc.relative_to(REPO_ROOT)}: restore needs a target directory: "
                f"{line.strip()}"
            )


def test_restore_passes_each_argument_once(tmp_path: Path) -> None:
    """A one-argument restore must not forward the snapshot twice."""
    stub = tmp_path / "restic"
    stub.write_text(
        '#!/bin/sh\nfor arg in "$@"; do printf \'ARG:%s\\n\' "$arg"; done\n',
        encoding="utf-8",
    )
    stub.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        "RESTIC_PASSWORD": "test",
    }

    cases = [
        (["restore", "latest"], ["restore", "latest", "--target", "/restore"]),
        (
            ["restore", "latest", "/tmp/restore", "--include", "/plexichat-home"],
            [
                "restore",
                "latest",
                "--target",
                "/tmp/restore",
                "--include",
                "/plexichat-home",
            ],
        ),
        (
            ["restore-files", "latest"],
            ["restore", "latest", "--target", "/restore"],
        ),
    ]
    for argv, expected in cases:
        result = subprocess.run(
            ["bash", str(BACKUP_SH), *argv],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        forwarded = [
            line[len("ARG:") :]
            for line in result.stdout.splitlines()
            if line.startswith("ARG:")
        ]
        assert forwarded == expected, argv


def test_documented_snapshot_path_matches_script_default() -> None:
    match = re.search(
        r'BACKUP_DB_DUMP_PATH="\$\{BACKUP_DB_DUMP_PATH:-([^}]+)\}"', _read(COMMON_SH)
    )
    assert match, "BACKUP_DB_DUMP_PATH default not found in common.sh"
    assert match.group(1) == "/tmp/backup/db"

    in_snapshot = match.group(1).lstrip("/") + "/plexichat.sql.gz"
    runbook = _read(RUNBOOK)
    assert in_snapshot in runbook
    assert f"latest {in_snapshot}" in runbook, (
        "the dump example must use the path restic actually stores"
    )


def test_documented_backup_env_vars_are_real() -> None:
    documented = set(re.findall(r"(?m)^(BACKUP_[A-Z_]+)=", _read(RUNBOOK)))
    assert documented, "no BACKUP_* assignments found in the runbook"
    known = set(re.findall(r"(?m)^(BACKUP_[A-Z_]+)=", _read(COMMON_SH)))
    known |= set(re.findall(r"BACKUP_[A-Z_]+", _read(COMPOSE)))
    assert documented <= known, (
        f"runbook documents variables no script or compose file reads: "
        f"{documented - known}"
    )


def test_runbook_services_and_volumes_exist() -> None:
    compose = yaml.safe_load(_read(COMPOSE))
    services = set(compose.get("services") or {})
    volumes = set(compose.get("volumes") or {})
    assert {"backup", "backend", "db"} <= services, "runbook names a missing service"
    assert {"plexichat_home", "rustfs_data", "backup_repo"} <= volumes, (
        "runbook names a missing volume"
    )


def test_runbook_mounts_project_prefixed_compose_volumes() -> None:
    """``docker compose run -v`` does not add the project prefix itself.

    Compose names the stack's volumes ``<project>_<key>`` (for example
    ``plexichat_plexichat_home``). A bare ``-v plexichat_home:/target`` mounts a
    different, empty volume, so the restored files never reach the stack.
    """
    volumes = set(yaml.safe_load(_read(COMPOSE)).get("volumes") or {})
    named_mounts = [
        (source, target)
        for source, target in MOUNT_RE.findall(_read(RUNBOOK))
        if not source.startswith("/")
    ]
    assert named_mounts, "expected named-volume mounts in the runbook restore steps"
    for source, target in named_mounts:
        assert source.startswith(f"{COMPOSE_PROJECT_NAME}_"), (
            f"{source!r} ({target}) is missing the Compose project prefix "
            f"{COMPOSE_PROJECT_NAME!r}; docker compose run would create a new volume"
        )
        key = source.removeprefix(f"{COMPOSE_PROJECT_NAME}_")
        assert key in volumes, f"{source!r} ({target}) is not a Compose volume"


def test_runbook_verification_queries_use_real_tables() -> None:
    """The post-restore integrity queries must name tables the schema creates."""
    queried = set(TABLE_QUERY_RE.findall(_read(RUNBOOK)))
    assert queried, "expected SQL verification queries in the runbook"

    schema_tables: set[str] = set()
    for schema in (REPO_ROOT / "src" / "core").rglob("schema.py"):
        schema_tables |= set(TABLE_CREATE_RE.findall(_read(schema)))
    assert schema_tables, "no CREATE TABLE statements found in src/core schemas"
    assert not (queried - schema_tables), (
        f"runbook queries tables the schema does not create: {queried - schema_tables}"
    )


def test_runbook_kek_flags_exist() -> None:
    documented = set(re.findall(r"--kek-[a-z-]+", _read(RUNBOOK)))
    assert documented, "expected KEK migration flags in the runbook"
    implemented = set(re.findall(r'"(--kek-[a-z-]+)"', _read(CLI_MAIN)))
    assert documented <= implemented, (
        f"runbook documents KEK flags the CLI does not implement: "
        f"{documented - implemented}"
    )
