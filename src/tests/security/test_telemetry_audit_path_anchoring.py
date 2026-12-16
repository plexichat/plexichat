"""A relative telemetry ``audit_log_path`` must not anchor to the CWD.

``AuditChain`` used ``telemetry.audit_log_path`` (and an explicit relative
``path``) verbatim, so the JSONL trail and its head, lock and HMAC key
sidecars derived from a bare relative path split across workers launched
from different directories, each minting its own per-CWD key. This is the
sibling case of the DeletionLog anchoring fix (see
``src/tests/auth/test_deletion_log_path_anchoring.py``): relative values
belong under the platform data base (``PLEXICHAT_DATA_DIR`` here), never
the process CWD. Anchoring is lexical (``os.path.abspath``, not
``Path.resolve``) so a symlinked log path still reaches the ``O_NOFOLLOW``
custody check as a symlink and is refused.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import utils.config as config_mod
from src.core.telemetry.audit import AuditChain

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _fake_get(relative: str):
    def fake_get(key, default=None):
        if key == "telemetry.audit_log_path":
            return relative
        return default if default is not None else {}

    return fake_get


def test_relative_configured_audit_path_anchors_to_data_base_not_cwd(
    tmp_path, monkeypatch
):
    data_base = tmp_path / "data"
    expected = (data_base / "admin_audit_chain.jsonl").resolve()
    cwd = tmp_path / "cwd"
    cwd.mkdir()

    monkeypatch.setattr(config_mod, "get", _fake_get("admin_audit_chain.jsonl"))
    monkeypatch.setenv("PLEXICHAT_DATA_DIR", str(data_base))
    monkeypatch.chdir(cwd)

    chain = AuditChain(durable=False)
    assert chain.path == expected

    chain.append("login", "1")

    assert expected.is_file()
    head = expected.with_suffix(".head")
    assert head.is_file()
    assert (data_base / "admin_audit_chain.head.key").is_file()
    assert not (cwd / "admin_audit_chain.jsonl").exists()
    assert not (cwd / "admin_audit_chain.head.key").exists()
    assert chain.verify_chain() == (True, 1, None)


def test_relative_explicit_audit_path_anchors_to_data_base_not_cwd(
    tmp_path, monkeypatch
):
    data_base = tmp_path / "data"
    expected = (data_base / "explicit.jsonl").resolve()
    cwd = tmp_path / "cwd"
    cwd.mkdir()

    monkeypatch.setenv("PLEXICHAT_DATA_DIR", str(data_base))
    monkeypatch.chdir(cwd)

    chain = AuditChain("explicit.jsonl", durable=False)
    assert chain.path == expected
    chain.append("login", "1")
    assert expected.is_file()
    assert not (cwd / "explicit.jsonl").exists()
    assert chain.verify_chain() == (True, 1, None)


def test_absolute_audit_path_is_preserved(tmp_path):
    target = tmp_path / "somewhere" / "audit.jsonl"
    chain = AuditChain(str(target), durable=False)
    assert chain.path == Path(os.path.abspath(str(target)))


def test_symlinked_audit_path_still_refused_after_anchoring(tmp_path):
    target = tmp_path / "elsewhere" / "real.jsonl"
    target.parent.mkdir(parents=True)
    target.write_text("")
    link = tmp_path / "link.jsonl"
    link.symlink_to(target)

    chain = AuditChain(str(link), durable=False)
    # Lexical anchoring must not resolve the symlink away before custody checks.
    assert chain.path == Path(os.path.abspath(str(link)))
    assert chain.path.is_symlink()
    with pytest.raises(OSError):
        chain.append("login", "1")
    assert target.read_text() == ""
