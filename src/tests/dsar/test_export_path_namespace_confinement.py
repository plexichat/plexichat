"""Regression: DSAR path confinement must also confine the object namespace.

``safe_join`` against ``dsar.local_path`` proves a stored path resolves
inside the local export root, but the download/scrub paths then hand the
same value to whichever storage backend is configured. For the database
backend there is no filesystem root at all: ``media_blobs.path`` is shared
with ordinary media uploads, so a path like ``image/2026/01/01/<id>.jpg``
passes the local-root lexical check while naming a *media* object, not a
DSAR export. The same applies to any in-root name outside the ``dsar/``
layout every export is written under (``ExportFormatGenerator`` always
stores ``dsar/<YYYY>/<MM>/[claim/]dsar_<id>.<ext>``).

A tampered ``dsar_requests`` row (shared table) naming a media-blob path
must therefore be refused on download (read of another object type) and
in the scrub's backend delete (deletion of another object type), exactly
like an outside-root absolute path. The reaper is a direct scrub caller
whose only pre-check id-binds ``dsar_<id>`` names, so the namespace gate
lives in the confinement helpers and in the scrub choke point itself.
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
    def __init__(self, row=None):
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
    # "database" backend skips the legacy local os.path.exists probe, so
    # the confinement guard itself is what decides (as in the download
    # confinement tests). It is also the backend whose object namespace
    # is shared with media blobs.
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


def test_download_rejects_media_namespace_path(export_env):
    """A media-blob key is not a DSAR export, whatever the local root says."""
    row = _row(9500000001, "image/2026/01/01/victim.jpg")
    assert _download(row) is None


def test_download_rejects_in_root_non_dsar_name(export_env):
    row = _row(9500000002, "victim.json")
    assert _download(row) is None


def test_download_rejects_traversal_out_of_dsar_namespace(export_env):
    """``dsar/../victim.json`` resolves inside the root but outside dsar/."""
    row = _row(9500000003, "dsar/../victim.json")
    assert _download(row) is None


def test_download_still_serves_dsar_namespace_export(export_env):
    rid = 9500000004
    rel = f"dsar/2026/11/dsar_{rid}.json"
    artifact = export_env / rel
    artifact.parent.mkdir(parents=True, exist_ok=True)
    artifact.write_text("{}")
    result = _download(_row(rid, rel))
    assert result is not None
    assert result["storage_path"] == rel


class _RecordingBackend:
    def __init__(self):
        self.deleted = []

    def delete(self, path):
        self.deleted.append(path)
        return True


class _NoAudit:
    def log_deletion_event(self, *args, **kwargs):
        pass


def test_scrub_refuses_backend_delete_outside_dsar_namespace(export_env, monkeypatch):
    """The scrub choke point must not delete a media object via the backend.

    The account-erasure reaper calls ``_scrub_export_files`` directly with
    only a ``dsar_<id>`` basename binding check, which a media path passes.
    Before this gate the backend delete removed the named media blob.
    """
    from src.core.dsar import export_formats as ef

    backend = _RecordingBackend()
    monkeypatch.setattr(
        ef.ExportFormatGenerator, "_build_storage", lambda self: backend
    )
    monkeypatch.setattr(DSARManager, "_get_audit_log", lambda self: _NoAudit())

    row = _row(9500000005, "image/2026/01/01/victim.jpg")
    removed = DSARManager(_FakeDB(row))._scrub_export_files(row)

    assert removed is False
    assert backend.deleted == [], "scrub deleted a non-DSAR object through the backend"


def test_scrub_still_deletes_dsar_namespace_export(export_env, monkeypatch):
    from src.core.dsar import export_formats as ef

    backend = _RecordingBackend()
    monkeypatch.setattr(
        ef.ExportFormatGenerator, "_build_storage", lambda self: backend
    )
    monkeypatch.setattr(DSARManager, "_get_audit_log", lambda self: _NoAudit())

    rid = 9500000006
    rel = f"dsar/2026/11/dsar_{rid}.json"
    removed = DSARManager(_FakeDB(_row(rid, rel)))._scrub_export_files(_row(rid, rel))

    assert removed is True
    assert backend.deleted == [rel]
