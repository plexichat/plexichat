"""A relative ``dsar.audit_log.file_path`` must not anchor to the CWD.

``DSARLog`` used the configured path verbatim: the JSONL log, its HMAC
key sidecar, and its lock sidecar all derived from a bare relative path,
so workers launched from different directories appended to different
chains (each minting its own key sidecar) and cross-worker evidence
verification broke. Mirror the transcript-export anchoring: relative
values belong under the platform data base (``PLEXICHAT_DATA_DIR`` here).
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import src.core.dsar.audit_log as audit_mod
from src.core.dsar.audit_log import DSARLog

pytestmark = [pytest.mark.security, pytest.mark.unit]


def test_relative_audit_log_path_anchors_to_data_base_not_cwd(tmp_path, monkeypatch):
    data_base = tmp_path / "data"
    expected = (data_base / "dsar_audit_log.jsonl").resolve()
    cwd = tmp_path / "cwd"
    cwd.mkdir()

    def fake_get(key, default=None):
        if key == "dsar.audit_log":
            return {"file_path": "dsar_audit_log.jsonl", "hash_chain_enabled": True}
        return default if default is not None else {}

    monkeypatch.setattr(audit_mod.config, "get", fake_get)
    monkeypatch.setenv("PLEXICHAT_DATA_DIR", str(data_base))
    monkeypatch.chdir(cwd)

    log = DSARLog()
    assert log.file_path == str(expected)
    assert log._key_error is None

    log.log_event(1, "EXPORTED", "dsar_request:1")

    assert expected.is_file()
    assert (data_base / "dsar_audit_log.jsonl.key").is_file()
    assert not (cwd / "dsar_audit_log.jsonl").exists()
    assert not (cwd / "dsar_audit_log.jsonl.key").exists()
    assert log.verify_chain() == (True, 1, None)


def test_absolute_audit_log_path_is_preserved(tmp_path):
    target = tmp_path / "somewhere" / "audit.jsonl"
    log = DSARLog(file_path=str(target))
    assert log.file_path == os.path.abspath(str(target))
    assert log._key_error is None


def test_symlinked_audit_log_path_still_refused_after_anchoring(tmp_path):
    target = tmp_path / "elsewhere" / "real.jsonl"
    target.parent.mkdir(parents=True)
    target.write_text("")
    link = tmp_path / "link.jsonl"
    link.symlink_to(target)

    log = DSARLog(file_path=str(link))
    # Lexical anchoring must not resolve the symlink away before the
    # O_NOFOLLOW custody check in _open_log_append can refuse it.
    assert log.file_path == os.path.abspath(str(link))
    assert Path(log.file_path).is_symlink()
    with pytest.raises(OSError):
        log.log_event(1, "EXPORTED", "dsar_request:1")
    assert target.read_text() == ""
