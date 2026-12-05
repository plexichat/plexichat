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


def test_download_still_serves_in_store_export(export_env):
    session = export_env / "gen_sec117"
    session.mkdir()
    artifact = session / ("export_" + "F" * 43 + ".json")
    artifact.write_text("[]")
    eid = artifact.stem
    _ready(eid, artifact)
    assert _svc().get_export_file_path(eid, "42") == str(artifact.resolve())
