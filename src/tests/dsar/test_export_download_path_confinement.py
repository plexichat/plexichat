"""Regression: the DSAR export download must confine its stored path on read.

``dsar_requests.storage_path`` is read back from a table shared with other
workers, so it is untrusted. The expiry and erasure cleanup paths already
confine it with realpath + relative_to and bind the object name to the row's
own id before deleting it. The download getter feeds the same value to the
storage backend's ``retrieve_stream`` (which opens the file); it must apply
the identical rule before that read. A tampered row, a planted symlink, a
``..`` traversal or a guessed cross-subject id must never turn a download
into a read of an arbitrary host file or of another subject's export.
"""

from __future__ import annotations

import time

import pytest

import utils.config as config
from src.core.dsar.manager import DSARManager


class _FakeCursor:
    rowcount = 1

    def close(self):
        pass


class _FakeDB:
    def __init__(self, row):
        self._row = row

    def fetch_one(self, sql, params=()):
        return dict(self._row) if self._row else None

    def fetch_all(self, sql, params=()):
        return []

    def execute(self, sql, params=()):
        return _FakeCursor()


@pytest.fixture
def export_env(tmp_path, monkeypatch):
    root = tmp_path / "exports" / "dsar"
    root.mkdir(parents=True)
    cfg = {
        "media": {"storage_backend": "database"},
        "dsar": {"local_path": str(root)},
    }
    monkeypatch.setattr(config, "get", lambda key, default=None: cfg.get(key, default))
    return root


def _row(request_id, path, backend="database"):
    # "database" backend skips the legacy local os.path.exists probe so the
    # confinement guard itself is what decides; the path layout is identical
    # for every backend (ExportFormatGenerator._build_storage_path).
    return {
        "id": request_id,
        "user_id": 42,
        "status": "ready",
        "format": "json",
        "checksum": "abc",
        "file_size_bytes": 2,
        "storage_backend": backend,
        "storage_path": path,
        "expires_at": int(time.time()) + 3600,
    }


def _download(row):
    return DSARManager(_FakeDB(row)).get_export_file(row["id"], 42)


def test_download_rejects_absolute_path_outside_export_root(export_env, tmp_path):
    victim = tmp_path / "victim.json"
    victim.write_text("secret")
    assert _download(_row(9400000001, str(victim))) is None


def test_download_rejects_symlink_escape_inside_store(export_env, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir(exist_ok=True)
    (outside / "secret.json").write_text("secret")
    link = export_env / "escape"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    assert _download(_row(9400000002, "escape/secret.json")) is None


def test_download_rejects_traversal_path(export_env):
    assert _download(_row(9400000003, "dsar/../../../etc/passwd")) is None


def test_download_rejects_symlink_alias_to_other_subjects_in_root_export(export_env):
    """The id binding must apply to the resolved name, not only the link name.

    A stored ``dsar_<own_id>.json`` that is a symlink to another
    subject's in-root ``dsar_<victim_id>.json`` resolves inside the
    export root and carries an innocuous stored name, so containment +
    stored-name binding alone would serve the victim's bytes.
    """
    own = 9400000010
    victim_id = 9400000099
    rel = f"dsar/2026/11/dsar_{own}.json"
    victim = export_env / "dsar" / "2026" / "11" / f"dsar_{victim_id}.json"
    victim.parent.mkdir(parents=True, exist_ok=True)
    victim.write_text("{}")
    link = export_env / rel
    try:
        link.symlink_to(victim)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    assert _download(_row(own, rel)) is None


def test_download_rejects_guessed_cross_subject_id(export_env):
    other = 9400000099
    assert _download(_row(9400000004, f"dsar/2026/11/dsar_{other}.json")) is None


def test_download_still_serves_in_store_export(export_env):
    rid = 9400000005
    rel = f"dsar/2026/11/dsar_{rid}.json"
    artifact = export_env / rel
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("{}")
    result = _download(_row(rid, rel))
    assert result is not None
    assert result["storage_path"] == rel


def test_local_download_probes_export_root_not_cwd(export_env, tmp_path, monkeypatch):
    """The local existence probe must resolve relative paths in the store.

    The normal stored form is backend-relative (``dsar/2026/11/...``) and
    the local backend writes it under the configured export root, so a
    bare ``os.path.exists`` on the stored value resolves against the
    process CWD and reports a live export missing.
    """
    rid = 9400000007
    rel = f"dsar/2026/11/dsar_{rid}.json"
    artifact = export_env / rel
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("{}")
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)

    result = _download(_row(rid, rel, backend="local"))

    assert result is not None
    assert result["storage_path"] == rel


def test_local_download_ignores_cwd_only_file(export_env, tmp_path, monkeypatch):
    """A CWD-relative namesake must not satisfy the local existence probe."""
    rid = 9400000008
    rel = f"dsar/2026/11/dsar_{rid}.json"
    cwd = tmp_path / "cwd"
    decoy = cwd / rel
    decoy.parent.mkdir(parents=True)
    decoy.write_text("{}")
    monkeypatch.chdir(cwd)

    assert _download(_row(rid, rel, backend="local")) is None


def test_relative_local_path_anchors_to_data_base_not_cwd(
    tmp_path, monkeypatch
):
    """A relative ``dsar.local_path`` must anchor where the backend writes.

    ``LocalStorage`` anchors a relative base path to the platform data
    base (``resolve_config_path(..., base=data_base_dir())``), never the
    CWD. The download confinement check and the local existence probe
    derived the export root with ``Path(value).resolve()``, which anchors
    a relative value to the CWD instead: a live in-store export was
    reported missing and a CWD namesake could satisfy the probe.
    """
    import os

    data_base = tmp_path / "data"
    root = data_base / "exports" / "dsar"
    rid = 9400000012
    rel = f"dsar/2026/11/dsar_{rid}.json"
    artifact = root / rel
    artifact.parent.mkdir(parents=True)
    artifact.write_text("{}")
    cfg = {
        "media": {"storage_backend": "local"},
        "dsar": {"local_path": "exports/dsar"},
    }
    monkeypatch.setattr(config, "get", lambda key, default=None: cfg.get(key, default))
    monkeypatch.setenv("PLEXICHAT_DATA_DIR", str(data_base))
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)

    result = _download(_row(rid, rel, backend="local"))
    assert result is not None
    assert result["storage_path"] == rel

    # With the in-store export gone, a CWD-relative namesake at the same
    # relative location must not satisfy the probe.
    artifact.unlink()
    decoy = cwd / "exports" / "dsar" / rel
    decoy.parent.mkdir(parents=True)
    decoy.write_text("{}")
    assert _download(_row(rid, rel, backend="local")) is None
    assert os.path.exists(decoy)


def test_orphan_sweep_uses_data_base_anchored_root_not_cwd(tmp_path, monkeypatch):
    """The orphan sweep must scan the backend's tree, not a CWD namesake.

    ``_sweep_orphaned_files`` built its base as a bare ``Path(value)``
    (no ``~`` expansion, no resolution), so a relative ``dsar.local_path``
    made it rglob -- and unlink aged files in -- a CWD-relative tree
    while the real in-store orphans were never swept.
    """
    import os
    import time as _time

    from src.core.dsar.harvester import DSARHarvester

    data_base = tmp_path / "data"
    root = data_base / "exports" / "dsar"
    root.mkdir(parents=True)
    orphan = root / "dsar_9400000013.json"
    orphan.write_text("{}")
    old = _time.time() - 30 * 86400
    os.utime(orphan, (old, old))

    cwd = tmp_path / "cwd"
    decoy_root = cwd / "exports" / "dsar"
    decoy_root.mkdir(parents=True)
    decoy = decoy_root / "dsar_9400000014.json"
    decoy.write_text("{}")
    os.utime(decoy, (old, old))

    cfg = {
        "media": {"storage_backend": "local"},
        "dsar": {"local_path": "exports/dsar"},
    }
    monkeypatch.setattr(config, "get", lambda key, default=None: cfg.get(key, default))
    monkeypatch.setenv("PLEXICHAT_DATA_DIR", str(data_base))
    monkeypatch.chdir(cwd)

    DSARHarvester(_FakeDB(None))._sweep_orphaned_files()

    assert not orphan.exists()
    assert decoy.exists()


def test_expired_download_does_not_delete_path_outside_export_root(
    export_env, tmp_path, monkeypatch
):
    """The expiry branch scrubs before the download getter's confinement check.

    ``dsar_requests.storage_path`` is untrusted (shared table), and the
    scrub's legacy absolute-path fallback removes whatever path the row
    names. An expired row pointing outside the export root must not be
    scrubbed from a download request.
    """
    from src.core.dsar.manager import DSARManager

    victim = tmp_path / "victim.json"
    victim.write_text("secret")
    row = _row(9400000006, str(victim))
    row["expires_at"] = int(time.time()) - 60

    class _NoAudit:
        def log_deletion_event(self, *args, **kwargs):
            pass

    monkeypatch.setattr(DSARManager, "_get_audit_log", lambda self: _NoAudit())

    assert _download(row) is None
    assert victim.exists()
