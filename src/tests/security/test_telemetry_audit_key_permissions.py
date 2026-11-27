"""Local HMAC key sidecar custody: permissive files must fail closed.

The telemetry audit chain's auto-generated HMAC key is the chain's trust
anchor. A pre-existing key sidecar that is group/world-readable (or a symlink
planted at its predictable path) leaks that secret to a local actor, who can
then recompute every checksum and forge the privileged-action audit trail.
Loading such a sidecar must fail closed; private (0600) sidecars keep working.
"""

from __future__ import annotations

import os

import pytest

from src.core.security.hardening import HardeningViolation
from src.core.telemetry.audit import AuditChain

pytestmark = [pytest.mark.security, pytest.mark.unit]


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_world_readable_key_sidecar_fails_closed(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    key_path = tmp_path / "audit.jsonl.head.key"
    key_path.write_text("a" * 64 + "\n", encoding="ascii")
    os.chmod(key_path, 0o644)

    chain = AuditChain(str(log_path), durable=False)

    assert chain._key_error is not None
    assert "permission" in chain._key_error.lower()
    assert chain.verify_chain()[0] is False
    with pytest.raises(HardeningViolation):
        chain.append("user.ban", 42)


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_group_readable_key_sidecar_fails_closed(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    key_path = tmp_path / "audit.jsonl.head.key"
    key_path.write_text("b" * 64 + "\n", encoding="ascii")
    os.chmod(key_path, 0o640)

    chain = AuditChain(str(log_path), durable=False)

    assert chain._key_error is not None
    assert chain.verify_chain()[0] is False


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks only")
def test_symlinked_key_sidecar_fails_closed(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    key_path = tmp_path / "audit.jsonl.head.key"
    target = tmp_path / "outside.key"
    target.write_text("c" * 64 + "\n", encoding="ascii")
    os.chmod(target, 0o600)
    key_path.symlink_to(target)

    chain = AuditChain(str(log_path), durable=False)

    assert chain._key_error is not None
    assert chain.verify_chain()[0] is False


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_private_key_sidecar_still_loads_and_chains(tmp_path):
    log_path = tmp_path / "audit.jsonl"
    key_path = tmp_path / "audit.jsonl.head.key"
    key_path.write_text("d" * 64 + "\n", encoding="ascii")
    os.chmod(key_path, 0o600)

    chain = AuditChain(str(log_path), durable=False)

    assert chain._key_error is None
    result = chain.append("user.ban", 42)
    assert result["key_id"] == "local"
    assert result["seq"] == 1
    assert chain.verify_chain() == (True, 1, None)
