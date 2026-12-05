"""Regression: the telemetry audit lock sidecar must not be a symlink hop.

``AuditChain._exclusive`` used to open the predictable ``<path>.lock`` sidecar
with ``open(lock_path, "a+b")``. ``open`` follows symlinks, so a local actor
who can create files in the audit directory could plant a symlink at that
predictable name and have the process open/flock an arbitrary target instead
of a private lock file. Unlike the log/head/key paths (already hardened with
``O_NOFOLLOW``), the lock sidecar was left following symlinks.

This test plants a symlink at the lock path and proves the lock open can no
longer be redirected. It FAILS on the pre-fix code (the symlink is followed and
no error is raised).
"""

from __future__ import annotations

import os

import pytest

from src.core.telemetry.audit import AuditChain

pytestmark = [pytest.mark.security, pytest.mark.unit]


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_exclusive_lock_refuses_planted_symlink(tmp_path):
    log_path = tmp_path / "admin_audit_chain.jsonl"
    victim = tmp_path / "victim.txt"
    sentinel = "DO_NOT_TOUCH\n"
    victim.write_text(sentinel)

    chain = AuditChain(
        str(log_path),
        durable=False,
        chain_key="k" * 32,
        chain_key_id="test",
    )
    # The lock path is predictable and lives beside the log in the (possibly
    # shared) audit directory -- exactly what a local actor can plant.
    lock_path = log_path.with_suffix(".lock")
    assert lock_path.parent == log_path.parent
    os.symlink(str(victim), str(lock_path))

    # Non-vacuity: the planted entry really is a symlink to a writable file,
    # so the unpatched ``open(..., "a+b")`` would follow it and succeed.
    assert lock_path.is_symlink()
    assert victim.read_text() == sentinel

    with pytest.raises(OSError):
        with chain._exclusive():
            pass

    # Fail closed: the symlink is never followed or replaced, and the target
    # is left byte-for-byte untouched.
    assert lock_path.is_symlink()
    assert victim.read_text() == sentinel


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_exclusive_lock_still_created_for_normal_use(tmp_path):
    """The fix must preserve normal lock behaviour: a private regular file."""
    log_path = tmp_path / "audit.jsonl"
    chain = AuditChain(
        str(log_path),
        durable=False,
        chain_key="k" * 32,
        chain_key_id="test",
    )

    result = chain.append("user.ban", 42)

    assert result["seq"] == 1
    lock_path = log_path.with_suffix(".lock")
    assert lock_path.is_file()
    assert not lock_path.is_symlink()
