"""A relative account-deletion ``audit_log.file_path`` must not anchor to the CWD.

``DeletionLog`` used the configured path verbatim: the JSONL log and its
HMAC key sidecar derived from a bare relative path, so workers launched
from different directories appended to different chains (each minting its
own key sidecar) and cross-worker evidence verification broke. This is
the sibling case of the DSAR audit-log anchoring fix (see
``src/tests/dsar/test_audit_log_path_anchoring.py``): relative values
belong under the platform data base (``PLEXICHAT_DATA_DIR`` here), never
the process CWD.
"""

from __future__ import annotations

import pytest

import src.core.auth.deletion_log as dl_mod
from src.core.auth.deletion_log import DeletionLog

pytestmark = [pytest.mark.security, pytest.mark.unit]


def test_relative_deletion_log_path_anchors_to_data_base_not_cwd(tmp_path, monkeypatch):
    data_base = tmp_path / "data"
    expected = (data_base / "deletion_log.jsonl").resolve()
    cwd = tmp_path / "cwd"
    cwd.mkdir()

    def fake_get(key, default=None):
        if key == "authentication.account_deletion.audit_log":
            return {"file_path": "deletion_log.jsonl", "hash_chain_enabled": True}
        return default if default is not None else {}

    monkeypatch.setattr(dl_mod.config, "get", fake_get)
    monkeypatch.setenv("PLEXICHAT_DATA_DIR", str(data_base))
    monkeypatch.chdir(cwd)

    log = DeletionLog()
    assert log.file_path == str(expected)
    assert log._key_error is None

    log.log_event(1, "PURGED", "user:1")

    assert expected.is_file()
    assert (data_base / "deletion_log.jsonl.key").is_file()
    assert not (cwd / "deletion_log.jsonl").exists()
    assert not (cwd / "deletion_log.jsonl.key").exists()
    assert log.verify_chain() == (True, 1, None)


def test_absolute_deletion_log_path_is_preserved(tmp_path):
    target = tmp_path / "somewhere" / "deletion.jsonl"
    log = DeletionLog(file_path=str(target))
    assert log.file_path == str(target.resolve())
    assert log._key_error is None
