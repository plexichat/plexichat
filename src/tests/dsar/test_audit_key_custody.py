"""DSAR audit chain key custody: always keyed, owner-only, fail-closed.

The DSAR audit chain used to be unkeyed unless an operator explicitly set
``chain_key``.  A writer with access to the JSONL log could then recompute
every unkeyed SHA-256 checksum from the public ``prev_hash`` value and forge
GDPR audit evidence.  New chains must instead carry a 256-bit CSPRNG key in
an owner-only sidecar, prefer an operator-supplied key, and fail closed when
that key is permissive, symlinked, or missing for a non-empty chain.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat

import pytest

from src.core.dsar.audit_log import DSARLog

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _rows(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def test_new_chain_is_always_keyed_with_strong_local_sidecar(tmp_path):
    path = tmp_path / "dsar.jsonl"
    log = DSARLog(file_path=str(path))
    log.log_event(1, "EXPORTED", "dsar_request:1")

    key_path = tmp_path / "dsar.jsonl.key"
    assert key_path.is_file()
    assert len(key_path.read_text(encoding="ascii").strip()) == 64  # token_hex(32)
    assert _rows(path)[0]["key_id"] == "local"
    assert log.verify_chain() == (True, 1, None)


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_local_key_sidecar_is_private_under_permissive_umask(tmp_path):
    path = tmp_path / "dsar.jsonl"
    old_umask = os.umask(0o022)
    try:
        DSARLog(file_path=str(path)).log_event(1, "EXPORTED", "dsar_request:1")
    finally:
        os.umask(old_umask)
    mode = stat.S_IMODE(os.stat(str(path) + ".key").st_mode)
    assert mode == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
@pytest.mark.parametrize("mode", [0o644, 0o640, 0o666])
def test_permissive_local_key_sidecar_fails_closed(tmp_path, mode):
    path = tmp_path / "dsar.jsonl"
    key_path = tmp_path / "dsar.jsonl.key"
    key_path.write_text("a" * 64 + "\n", encoding="ascii")
    os.chmod(key_path, mode)

    log = DSARLog(file_path=str(path))
    assert log._key_error is not None
    assert "permission" in log._key_error.lower()
    with pytest.raises(RuntimeError):
        log.log_event(1, "EXPORTED", "dsar_request:1")
    assert not path.exists() or not path.read_text().strip(), (
        "no unkeyed entry may be written"
    )


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlinks only")
def test_symlinked_local_key_sidecar_fails_closed(tmp_path):
    path = tmp_path / "dsar.jsonl"
    target = tmp_path / "outside.key"
    target.write_text("c" * 64 + "\n", encoding="ascii")
    os.chmod(target, 0o600)
    (tmp_path / "dsar.jsonl.key").symlink_to(target)

    log = DSARLog(file_path=str(path))
    assert log._key_error is not None
    with pytest.raises(RuntimeError):
        log.log_event(1, "EXPORTED", "dsar_request:1")


def test_missing_sidecar_for_nonempty_chain_fails_closed(tmp_path):
    path = tmp_path / "dsar.jsonl"
    DSARLog(file_path=str(path)).log_event(1, "EXPORTED", "dsar_request:1")
    os.unlink(str(path) + ".key")

    log = DSARLog(file_path=str(path))
    assert "missing" in (log._key_error or "")
    assert log.verify_chain()[0] is False
    with pytest.raises(RuntimeError):
        log.log_event(1, "EXPORTED", "dsar_request:2")
    assert not os.path.exists(str(path) + ".key")


def test_operator_key_preferred_and_local_key_still_verifies(tmp_path):
    path = tmp_path / "dsar.jsonl"
    DSARLog(file_path=str(path)).log_event(1, "EXPORTED", "dsar_request:1")

    keyed = DSARLog(
        file_path=str(path), chain_key="operator-secret", chain_key_id="op"
    )
    keyed.log_event(2, "DELETED", "dsar_request:2")
    assert keyed.verify_chain() == (True, 2, None)
    assert [row["key_id"] for row in _rows(path)] == ["local", "op"]


def test_forged_unkeyed_entry_after_keyed_entry_is_rejected(tmp_path):
    path = tmp_path / "dsar.jsonl"
    DSARLog(file_path=str(path)).log_event(1, "EXPORTED", "dsar_request:1")

    rows = _rows(path)
    prev = rows[-1]["checksum"]
    forged = {
        "timestamp": 2,
        "user_id": 1,
        "identifier_hash": "0" * 64,
        "action": "APPROVED",
        "metadata": {},
        "prev_hash": prev,
    }
    content = json.dumps(forged, sort_keys=True)
    forged["checksum"] = hashlib.sha256((prev + content).encode()).hexdigest()
    path.write_text("\n".join(json.dumps(r) for r in rows + [forged]) + "\n")

    valid, count, error = DSARLog(file_path=str(path)).verify_chain()
    assert valid is False
    assert count == 1
    assert "downgrade" in error
