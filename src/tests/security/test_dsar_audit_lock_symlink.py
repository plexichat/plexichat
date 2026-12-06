"""Regression: the DSAR audit lock sidecar must not be a symlink hop.

``DSARLog._ensure_lock_file`` used ``os.path.exists(lock_path)`` plus
``open(lock_path, "wb")``, and ``log_event`` opened the same sidecar with
``open(lock_path, "r+b")``. Both follow symlinks. The sidecar name is the
predictable ``<audit log>.lock`` beside the log, so a local actor who can
create files in that directory can plant a symlink and have the process
create/truncate/open an arbitrary target (including one it should never
write to). Unlike the log path (already hardened with ``O_NOFOLLOW``), the
lock sidecar was left following symlinks.

These tests plant symlinks at the lock path and prove both opens fail closed.
They FAIL on the pre-fix code and pass once the sidecar is opened with
``O_NOFOLLOW`` and never ``O_TRUNC``.
"""

from __future__ import annotations

import os

import pytest

from src.core.dsar import audit_log as audit_log_module
from src.core.dsar.audit_log import DSARLog

pytestmark = [pytest.mark.security, pytest.mark.unit]


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_ensure_lock_file_refuses_dangling_symlink_victim(tmp_path):
    """A planted symlink must not cause a victim file to be created.

    Pre-fix: ``os.path.exists`` follows the dangling symlink, reports False,
    then ``open(lock_path, "wb")`` follows it again and creates/truncates the
    victim. Post-fix: the O_NOFOLLOW open fails with ELOOP and the victim is
    never touched.
    """
    log_path = tmp_path / "dsar_audit.jsonl"
    victim = tmp_path / "victim.txt"
    lock_path = tmp_path / "dsar_audit.lock"

    os.symlink(str(victim), str(lock_path))
    assert lock_path.is_symlink()
    assert not victim.exists()  # non-vacuous: the hop target is absent.

    log = DSARLog(file_path=str(log_path))
    log._ensure_lock_file()

    # Fail closed: no victim was created through the symlink and the planted
    # symlink is left in place (not replaced/overwritten).
    assert not victim.exists()
    assert lock_path.is_symlink()


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_ensure_lock_file_refuses_symlink_even_after_exists_race(tmp_path):
    """A symlink planted after the exists() check must still not be followed.

    This models the TOCTOU window deterministically: the pre-fix code
    short-circuits on ``os.path.exists`` and then calls ``open("wb")``. If the
    symlink appears in between, that open truncates an existing victim. The
    fix must rely on an atomic O_NOFOLLOW open, not on a prior stat check.
    """
    log_path = tmp_path / "dsar_audit.jsonl"
    victim = tmp_path / "victim.txt"
    sentinel = b"DO_NOT_TRUNCATE"
    victim.write_bytes(sentinel)
    lock_path = tmp_path / "dsar_audit.lock"

    os.symlink(str(victim), str(lock_path))
    assert lock_path.is_symlink()
    assert victim.read_bytes() == sentinel

    log = DSARLog(file_path=str(log_path))
    real_exists = os.path.exists

    def exists_race(path):
        # Pretend the lock path was absent at the stat check even though a
        # symlink is planted there now, forcing the create/open branch.
        if os.fspath(path) == str(lock_path):
            return False
        return real_exists(path)

    try:
        audit_log_module.os.path.exists = exists_race
        log._ensure_lock_file()
    finally:
        audit_log_module.os.path.exists = real_exists

    assert victim.read_bytes() == sentinel
    assert lock_path.is_symlink()


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_log_event_never_locks_a_symlinked_victim(tmp_path, monkeypatch):
    """``log_event`` must not open/flock the victim through the sidecar.

    msvcrt is simulated so the Windows byte-range-lock path is exercised
    deterministically on POSIX. The fake records the inode of every fd it
    locks; pre-fix, that is the victim inode because ``open(..., "r+b")``
    follows the planted symlink. Post-fix, the O_NOFOLLOW open raises and the
    catch-all falls through to the POSIX fcntl path, so the victim is never
    locked. Writing the real log entry still succeeds either way.
    """
    log_path = tmp_path / "dsar_audit.jsonl"
    victim = tmp_path / "victim.txt"
    sentinel = b"DO_NOT_TOUCH"
    victim.write_bytes(sentinel)
    lock_path = tmp_path / "dsar_audit.lock"

    os.symlink(str(victim), str(lock_path))
    assert lock_path.is_symlink()

    class FakeMsvcrt:
        LK_LOCK = 1
        LK_UNLCK = 2

        def __init__(self):
            self.locked_identities = []

        def locking(self, fd, mode, nbytes):
            st = os.fstat(fd)
            self.locked_identities.append((st.st_dev, st.st_ino, mode))

    fake_msvcrt = FakeMsvcrt()
    monkeypatch.setattr(audit_log_module, "msvcrt", fake_msvcrt)

    log = DSARLog(file_path=str(log_path))
    checksum = log.log_event(1, "REQUESTED", "user:1")
    assert checksum is not None

    victim_st = victim.stat()
    victim_identity = (victim_st.st_dev, victim_st.st_ino)
    assert all(
        (dev, ino) != victim_identity
        for dev, ino, _mode in fake_msvcrt.locked_identities
    )
    assert victim.read_bytes() == sentinel
    assert lock_path.is_symlink()

    # The real audit write still happened on the normal path.
    valid, count, err = log.verify_chain()
    assert valid is True, err
    assert count == 1


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_ensure_lock_file_still_creates_private_regular_file(tmp_path):
    """The fix must preserve normal behaviour: a private regular lock file."""
    log_path = tmp_path / "dsar_audit.jsonl"
    log = DSARLog(file_path=str(log_path))

    log._ensure_lock_file()
    log._ensure_lock_file()  # idempotent

    lock_path = tmp_path / "dsar_audit.lock"
    assert lock_path.is_file()
    assert not lock_path.is_symlink()
    assert lock_path.read_bytes() == b"\0"
    assert os.stat(lock_path).st_mode & 0o777 == 0o600
