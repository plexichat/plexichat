"""DSAR audit log artifacts must be private, not umask-derived.

The hash-chained DSAR audit log records user ids, identifier hashes and export
artifact storage paths -- all PII. On first write ``DSARLog`` opens the log with
a plain ``open(path, "a+")`` and creates its parent with a plain ``os.makedirs``;
under the common umask 022 that yields a world-readable 0644 log inside a
0755 directory. A local user can then read every subject's DSAR history.

This test drives the real append path under a known permissive umask and
asserts the on-disk mode of both the log file and the directory that holds it.
It FAILS on the pre-fix code (0644 file / 0755 dir).
"""

import os
import stat

import pytest

from src.core.dsar.audit_log import DSARLog

pytestmark = [pytest.mark.security, pytest.mark.unit]


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_dsar_audit_log_file_is_private_under_permissive_umask(tmp_path):
    log_path = tmp_path / "dsar_audit" / "dsar_audit_log.jsonl"
    audit = DSARLog(file_path=str(log_path))

    old_umask = os.umask(0o022)
    try:
        checksum = audit.log_event(
            user_id=42,
            action="EXPORTED",
            identifier="subject@example.com",
        )
    finally:
        os.umask(old_umask)

    # Non-vacuity: the append really happened and produced a chained record.
    assert checksum, "log_event did not return a chain checksum"
    assert log_path.is_file(), "log_event did not create the DSAR audit log file"
    mode = stat.S_IMODE(log_path.stat().st_mode)
    assert mode == 0o600, f"DSAR audit log file is not private: {oct(mode)}"

    parent_mode = stat.S_IMODE(log_path.parent.stat().st_mode)
    assert parent_mode == 0o700, (
        f"DSAR audit log directory is not private: {oct(parent_mode)}"
    )


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_existing_permissive_dsar_log_is_tightened_and_symlink_refused(tmp_path):
    """A pre-existing 0644 log is locked down; a planted symlink is refused."""
    log_path = tmp_path / "legacy_audit_log.jsonl"
    log_path.write_text("")
    os.chmod(log_path, 0o644)
    # Existing operator directories are deliberately left untouched.
    os.chmod(tmp_path, 0o755)

    audit = DSARLog(file_path=str(log_path))
    audit.log_event(user_id=1, action="EXPORTED", identifier="legacy@example.com")

    assert stat.S_IMODE(log_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o755

    # O_NOFOLLOW: a symlink planted at the configured path must not be written
    # through -- doing so could redirect PII into a world-readable target.
    link_path = tmp_path / "planted.jsonl"
    link_path.symlink_to(log_path)
    linked_audit = DSARLog(file_path=str(link_path))
    with pytest.raises(OSError):
        linked_audit.log_event(user_id=2, action="EXPORTED", identifier="x@example.com")
