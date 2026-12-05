"""Telemetry audit-chain artifacts must be private, not umask-derived.

``AuditChain`` writes the privileged-action audit trail -- actor ids and
payload details for administrative actions -- to a JSONL file with a plain
``open(path, "a")`` and creates its parent with a plain ``mkdir``. Under the
common umask 022 that leaves a world-readable 0644 log inside a 0755
directory, exposing privileged-action PII to every local user.

This test drives the real append path under a known permissive umask and
asserts the on-disk mode of the audit log and the directory that holds it.
It FAILS on the pre-fix code (0644 file / 0755 dir).
"""

import os
import stat

import pytest

from src.core.telemetry.audit import AuditChain

pytestmark = [pytest.mark.security, pytest.mark.unit]


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_audit_chain_file_is_private_under_permissive_umask(tmp_path):
    log_path = tmp_path / "nested" / "audit" / "admin_audit_chain.jsonl"

    old_umask = os.umask(0o022)
    try:
        chain = AuditChain(
            str(log_path),
            head_path=str(log_path) + ".head",
            durable=False,
        )
        result = chain.append("user.ban", 42, details={"reason": "pii"})
    finally:
        os.umask(old_umask)

    # Non-vacuity: the append really happened and produced a chained record.
    assert result["seq"] == 1
    assert result["checksum"]
    assert log_path.is_file(), "append did not create the audit log file"
    assert log_path.stat().st_size > 0

    mode = stat.S_IMODE(log_path.stat().st_mode)
    assert mode == 0o600, f"audit log file is not private: {oct(mode)}"

    parent_mode = stat.S_IMODE(log_path.parent.stat().st_mode)
    assert parent_mode == 0o700, (
        f"audit log directory is not private: {oct(parent_mode)}"
    )


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_existing_permissive_audit_log_is_tightened_and_symlink_refused(tmp_path):
    """A pre-existing 0644 log is locked down; a planted symlink is refused."""
    log_path = tmp_path / "legacy_audit.jsonl"
    log_path.write_text("")
    os.chmod(log_path, 0o644)
    # Existing operator directories are deliberately left untouched.
    os.chmod(tmp_path, 0o755)

    chain = AuditChain(str(log_path), head_path=str(log_path) + ".head", durable=False)
    chain.append("user.ban", 42)

    assert stat.S_IMODE(log_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o755

    # O_NOFOLLOW: a symlink planted at the configured path must not be written
    # through -- doing so could redirect privileged-action PII into a
    # world-readable target. Point it at an empty file so key minting succeeds
    # and the append actually reaches the open() of the audit path.
    target = tmp_path / "empty_target.jsonl"
    target.write_text("")
    link_path = tmp_path / "planted.jsonl"
    link_path.symlink_to(target)

    linked_chain = AuditChain(
        str(link_path), head_path=str(link_path) + ".head", durable=False
    )
    with pytest.raises(OSError):
        linked_chain.append("user.ban", 43)
