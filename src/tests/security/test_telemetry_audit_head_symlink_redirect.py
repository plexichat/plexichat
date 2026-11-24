"""Regression: the telemetry audit head temp write must not follow a symlink.

``AuditChain._write_head`` serialised the head sidecar to the predictable
``<head>.head.tmp`` path with ``open(path, "w")`` and then renamed it over the
real head. ``open(..., "w")`` follows symlinks, so a local actor who can create
files in the audit directory can plant a symlink at that temp path pointing at
an arbitrary writable file and have the head JSON clobber it.

The log file itself was previously hardened with ``O_NOFOLLOW``; the head
sidecar's temp write was left following symlinks. This test plants a symlink
at the temp path and proves the write can no longer be redirected.
"""

from __future__ import annotations

import json
import os

import pytest

from src.core.telemetry.audit import AuditChain

pytestmark = [pytest.mark.security, pytest.mark.unit]


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks")
def test_audit_head_temp_symlink_cannot_redirect_write(tmp_path):
    log_path = tmp_path / "admin_audit_chain.jsonl"
    head_path = tmp_path / "admin_audit_chain.head"
    victim = tmp_path / "victim.txt"
    sentinel = "DO_NOT_TOUCH\n"
    victim.write_text(sentinel)

    chain = AuditChain(
        str(log_path),
        head_path=str(head_path),
        durable=False,
        chain_key="k" * 32,
        chain_key_id="test",
    )

    # The head temp path is predictable and lives beside the head in the
    # (possibly shared) audit directory -- exactly what an attacker can plant.
    planted = head_path.with_suffix(".head.tmp")
    assert planted.parent == head_path.parent
    os.symlink(str(victim), str(planted))

    result = chain.append("user.ban", 42)

    # Non-vacuity: the append really ran and produced a chained record.
    assert result["seq"] == 1
    assert log_path.is_file() and log_path.stat().st_size > 0

    # The planted symlink must never be written through.
    assert victim.read_text() == sentinel, (
        "audit head write followed a planted symlink and clobbered an "
        "arbitrary file"
    )
    assert head_path.is_file() and not head_path.is_symlink()
    assert json.loads(head_path.read_text())["count"] == 1
