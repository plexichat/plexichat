"""Regression: the transcript-export download path must stay in its store.

Records are hydrated from JSON shared with other workers. The cleanup sweep
already confines the artifact path; the download getter must apply the same
realpath+relative_to rule before the route opens it with FileResponse.
"""

import time
from typing import Any, cast

import pytest

import utils.config as config_mod
from src.core.messaging.services.export import TranscriptExportService


@pytest.fixture
def export_env(tmp_path, monkeypatch):
    def fake_get(key, default=None):
        if key == "transcript_export":
            return {
                "storage_dir": str(tmp_path),
                "temporary_storage_hours": 24,
                "rate_limit": {"requests_per_hour": 1000},
            }
        return default if default is not None else {}

    monkeypatch.setattr(config_mod, "get", fake_get)
    TranscriptExportService._exports.clear()
    TranscriptExportService._hydrated = True
    yield tmp_path
    TranscriptExportService._exports.clear()
    TranscriptExportService._hydrated = False


def _svc():
    return TranscriptExportService(None, cast(Any, None), cast(Any, None))


def _ready(eid, path):
    TranscriptExportService._exports[eid] = {
        "export_id": eid,
        "user_id": "42",
        "status": "ready",
        "file_path": str(path),
        "expires_at": int(time.time()) + 3600,
    }


def test_download_rejects_path_outside_export_store(export_env):
    victim = export_env.parent / "sec117_victim.json"
    victim.write_text("secret")
    eid = "export_" + "C" * 43
    _ready(eid, victim)
    assert _svc().get_export_file_path(eid, "42") is None


def test_download_rejects_symlink_escape_inside_store(export_env):
    outside = export_env.parent / "sec117_outside"
    outside.mkdir(exist_ok=True)
    (outside / "secret.json").write_text("secret")
    link = export_env / "sec117_link"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    eid = "export_" + "D" * 43
    _ready(eid, link / "secret.json")
    assert _svc().get_export_file_path(eid, "42") is None


def test_download_rejects_traversal_path(export_env):
    eid = "export_" + "E" * 43
    _ready(eid, export_env / ".." / "sec117_escape.json")
    assert _svc().get_export_file_path(eid, "42") is None


def test_download_rejects_other_exports_artifact_inside_store(export_env):
    """In-store is not ownership: the resolved name must bind to this id.

    A tampered record naming another subject's in-store artifact directly
    passed confinement alone and served that transcript to this caller.
    """
    victim_eid = "export_" + "G" * 43
    session = export_env / "gen_victim"
    session.mkdir()
    victim = session / f"{victim_eid}.csv"
    victim.write_text("victim transcript")
    eid = "export_" + "H" * 43
    _ready(eid, victim)
    assert _svc().get_export_file_path(eid, "42") is None


def test_download_rejects_symlink_alias_to_other_exports_artifact(export_env):
    """An own-named symlink resolving to a victim artifact must not serve it.

    ``resolve()`` follows the link to a still-in-store victim artifact, so
    containment passes; only binding the resolved artifact name to this
    export id refuses it.
    """
    victim_eid = "export_" + "I" * 43
    session = export_env / "gen_victim"
    session.mkdir()
    victim = session / f"{victim_eid}.csv"
    victim.write_text("victim transcript")
    eid = "export_" + "J" * 43
    own_dir = export_env / "gen_own"
    own_dir.mkdir()
    link = own_dir / f"{eid}.csv"
    try:
        link.symlink_to(victim)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    _ready(eid, link)
    assert _svc().get_export_file_path(eid, "42") is None


def test_relative_storage_dir_anchors_to_data_base_not_cwd(tmp_path, monkeypatch):
    """A relative ``transcript_export.storage_dir`` must not anchor to the CWD.

    ``_storage_parent`` returned a bare ``Path(configured)``: generation
    persisted CWD-relative artifact paths and the download/cleanup
    confinement resolved the store root against whatever CWD the serving
    worker happened to run from, so a live in-store export was reported
    missing (and a CWD namesake could satisfy confinement) whenever the
    configured path was relative. Mirror the DSAR ``LocalStorage``
    anchoring: relative values belong under the platform data base.
    """
    data_base = tmp_path / "data"
    store = data_base / "transcript_exports"
    session = store / "gen_relative"
    session.mkdir(parents=True)
    eid = "export_" + "R" * 43
    artifact = session / f"{eid}.json"
    artifact.write_text("[]")

    cwd = tmp_path / "cwd"
    cwd.mkdir()
    decoy_session = cwd / "transcript_exports" / "gen_relative"
    decoy_session.mkdir(parents=True)
    (decoy_session / f"{eid}.json").write_text("decoy")

    def fake_get(key, default=None):
        if key == "transcript_export":
            return {
                "storage_dir": "transcript_exports",
                "temporary_storage_hours": 24,
                "rate_limit": {"requests_per_hour": 1000},
            }
        return default if default is not None else {}

    monkeypatch.setattr(config_mod, "get", fake_get)
    monkeypatch.setenv("PLEXICHAT_DATA_DIR", str(data_base))
    monkeypatch.chdir(cwd)
    TranscriptExportService._exports.clear()
    TranscriptExportService._hydrated = True
    try:
        assert TranscriptExportService._storage_parent() == store.resolve()
        _ready(eid, artifact)
        assert _svc().get_export_file_path(eid, "42") == str(artifact.resolve())
    finally:
        TranscriptExportService._exports.clear()
        TranscriptExportService._hydrated = False


def test_download_still_serves_in_store_export(export_env):
    session = export_env / "gen_sec117"
    session.mkdir()
    artifact = session / ("export_" + "F" * 43 + ".json")
    artifact.write_text("[]")
    eid = artifact.stem
    _ready(eid, artifact)
    assert _svc().get_export_file_path(eid, "42") == str(artifact.resolve())
