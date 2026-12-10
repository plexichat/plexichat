"""Regression: the deletion audit chain's key and log artifacts are private.

The account-deletion audit log is a tamper-evident HMAC chain. Its local key
sidecar is the trust anchor: a group/world-readable file (or a symlink planted
at the predictable path) leaks the secret to any local actor, who can then
recompute every checksum and forge GDPR-relevant evidence. The log itself
holds user ids and metadata and must not be created umask-derived (0644) or
written through a planted symlink.

The telemetry and DSAR audit chains already enforce this custody; the
deletion chain used to trust whatever was at the key path and to open its log
with a plain ``open(path, "a+")``.
"""

from __future__ import annotations

import os
import stat

import pytest

from src.core.auth import deletion_log as dl

pytestmark = [pytest.mark.security, pytest.mark.unit]


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
@pytest.mark.parametrize("mode", [0o644, 0o640, 0o666])
def test_permissive_key_sidecar_fails_closed(tmp_path, mode):
    path = tmp_path / "deletion.jsonl"
    key_path = tmp_path / "deletion.jsonl.key"
    key_path.write_text("a" * 64 + "\n", encoding="ascii")
    os.chmod(key_path, mode)

    log = dl.DeletionLog(file_path=str(path))

    assert log._key_error is not None
    assert "permission" in log._key_error.lower()
    assert log.verify_chain()[0] is False
    assert log.log_event(1, "SCHEDULED", "user-1") is None
    assert not path.exists(), "a refused key must not produce an audit row"


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks only")
def test_symlinked_key_sidecar_fails_closed(tmp_path):
    path = tmp_path / "deletion.jsonl"
    target = tmp_path / "outside.key"
    target.write_text("c" * 64 + "\n", encoding="ascii")
    os.chmod(target, 0o600)
    (tmp_path / "deletion.jsonl.key").symlink_to(target)

    log = dl.DeletionLog(file_path=str(path))

    assert log._key_error is not None
    assert log.verify_chain()[0] is False
    assert log.log_event(1, "SCHEDULED", "user-1") is None


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_private_key_sidecar_still_chains(tmp_path):
    path = tmp_path / "deletion.jsonl"
    key_path = tmp_path / "deletion.jsonl.key"
    key_path.write_text("d" * 64 + "\n", encoding="ascii")
    os.chmod(key_path, 0o600)

    log = dl.DeletionLog(file_path=str(path))

    assert log._key_error is None
    assert log.log_event(1, "SCHEDULED", "user-1")
    assert log.verify_chain() == (True, 1, None)


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_invalid_key_sidecar_fails_closed_instead_of_raising(tmp_path):
    key_path = tmp_path / "deletion.jsonl.key"
    key_path.write_bytes(b"\xff\xfe not a key")
    os.chmod(key_path, 0o600)

    log = dl.DeletionLog(file_path=str(tmp_path / "deletion.jsonl"))

    assert log._key_error is not None
    assert log.verify_chain()[0] is False
    assert log.log_event(1, "SCHEDULED", "user-1") is None


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_log_file_and_directory_are_private_under_permissive_umask(tmp_path):
    log_path = tmp_path / "nested" / "deletion" / "deletion.jsonl"

    old_umask = os.umask(0o022)
    try:
        log = dl.DeletionLog(file_path=str(log_path))
        assert log.log_event(1, "SCHEDULED", "user-1")
    finally:
        os.umask(old_umask)

    assert log_path.is_file()
    assert stat.S_IMODE(log_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(log_path.parent.stat().st_mode) == 0o700


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_existing_permissive_log_is_tightened(tmp_path):
    path = tmp_path / "legacy.jsonl"
    path.write_text("", encoding="utf-8")
    os.chmod(path, 0o644)

    log = dl.DeletionLog(file_path=str(path))
    assert log.log_event(1, "SCHEDULED", "user-1")

    assert stat.S_IMODE(path.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks only")
def test_symlinked_log_path_is_refused(tmp_path):
    target = tmp_path / "target.jsonl"
    target.write_text("", encoding="utf-8")
    link = tmp_path / "deletion.jsonl"
    link.symlink_to(target)

    log = dl.DeletionLog(file_path=str(link))

    assert log.log_event(1, "SCHEDULED", "user-1") is None
    assert target.read_text(encoding="utf-8") == ""
