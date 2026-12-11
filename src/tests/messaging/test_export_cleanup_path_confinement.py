"""Regression: expired-export cleanup must delete only files this service owns.

``_cleanup_expired`` consumes records hydrated from on-disk JSON written by
other workers. A tampered record must not let a TTL sweep delete a file
outside the export store, or use a traversal-shaped id to escape the records
directory.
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


def test_cleanup_does_not_delete_file_outside_export_store(export_env):
    victim = export_env.parent / "zb552_victim.txt"
    victim.write_text("keep me")
    eid = "export_" + "A" * 43
    TranscriptExportService._exports[eid] = {
        "export_id": eid,
        "user_id": "42",
        "status": "ready",
        "file_path": str(victim),
        "expires_at": int(time.time()) - 10,
    }
    _svc()._cleanup_expired()
    assert victim.exists()


def test_cleanup_does_not_delete_record_outside_records_dir(export_env):
    (export_env / "records").mkdir(exist_ok=True)
    victim = export_env.parent / "zb552_victim.json"
    victim.write_text("{}")
    bad_eid = "../../zb552_victim"
    TranscriptExportService._exports[bad_eid] = {
        "export_id": bad_eid,
        "expires_at": int(time.time()) - 10,
    }
    _svc()._cleanup_expired()
    assert victim.exists()


def _expired_record(eid, path):
    TranscriptExportService._exports[eid] = {
        "export_id": eid,
        "user_id": "42",
        "status": "ready",
        "file_path": str(path),
        "expires_at": int(time.time()) - 10,
    }


def test_cleanup_does_not_delete_other_exports_artifact_inside_store(export_env):
    """An expired record naming a victim artifact in-store must not delete it."""
    victim_eid = "export_" + "C" * 43
    session = export_env / "gen_victim"
    session.mkdir()
    victim = session / f"{victim_eid}.csv"
    victim.write_text("victim transcript")
    _expired_record("export_" + "D" * 43, victim)
    _svc()._cleanup_expired()
    assert victim.exists(), (
        "cleanup deleted another subject's export via a tampered record"
    )
    assert session.exists(), "cleanup must not rmdir the victim's session directory"


def test_cleanup_does_not_delete_via_symlink_alias_inside_store(export_env):
    """An own-named symlink alias must not turn TTL cleanup into a victim delete.

    ``resolve()`` follows the link to the victim's still-in-store artifact,
    so confinement alone passed and the sweep removed the *resolved*
    victim path (and tried to rmdir its session directory).
    """
    victim_eid = "export_" + "E" * 43
    session = export_env / "gen_victim"
    session.mkdir()
    victim = session / f"{victim_eid}.csv"
    victim.write_text("victim transcript")
    eid = "export_" + "F" * 43
    own_dir = export_env / "gen_own"
    own_dir.mkdir()
    link = own_dir / f"{eid}.csv"
    try:
        link.symlink_to(victim)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    _expired_record(eid, link)
    _svc()._cleanup_expired()
    assert victim.exists(), "cleanup followed an in-store symlink to another export"
    assert session.exists()


def test_cleanup_still_removes_in_store_export(export_env):
    session = export_env / "gen_confined"
    session.mkdir()
    artifact = session / ("export_" + "B" * 43 + ".json")
    artifact.write_text("[]")
    eid = artifact.stem
    TranscriptExportService._exports[eid] = {
        "export_id": eid,
        "user_id": "42",
        "status": "ready",
        "file_path": str(artifact),
        "expires_at": int(time.time()) - 10,
    }
    _svc()._cleanup_expired()
    assert not artifact.exists()
