"""Chunked-upload spool artifacts must be private, not umask-derived.

``ChunkedUploadManager`` pre-allocates each in-progress upload with a plain
``open(path, "wb")`` inside a directory made with a plain ``os.makedirs``.
Under the common umask 022 that leaves a world-readable 0644 spool file inside
a 0755 directory, exposing private user media (photos, documents, anything a
user uploads) to every local user on the host.

This test drives the real session-creation path under a known permissive umask
and asserts the on-disk mode of both the spool file and the directory that
holds it. It FAILS on the pre-fix code (0644 file / 0755 dir).
"""

import os
import stat
from pathlib import Path

import pytest

from src.core.media import chunked as chunked_module
from src.core.media.chunked import ChunkedUploadManager

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _InsertCursor:
    rowcount = 1


class _WorkingDB:
    """Minimal DB shim: no active sessions, the guarded INSERT succeeds."""

    def fetch_one(self, sql, params=None):
        return {"cnt": 0}

    def fetch_all(self, *args, **kwargs):
        return []

    def execute(self, sql, params=None):
        if "INSERT INTO media_upload_sessions" in sql:
            return _InsertCursor()
        return None


class _TempRootConfig:
    """Point the manager's temp root at a test-owned directory."""

    def __init__(self, root):
        self.root = str(root)

    def get(self, key, default=None):
        if key == "media":
            return {"temp_dir": self.root}
        return {} if default is None else default


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode bits only")
def test_chunked_upload_spool_is_private_under_permissive_umask(tmp_path, monkeypatch):
    monkeypatch.setattr(chunked_module, "config", _TempRootConfig(tmp_path))

    old_umask = os.umask(0o022)
    try:
        manager = ChunkedUploadManager(_WorkingDB())
        session = manager.create_session(
            user_id=1,
            filename="private-photo.png",
            content_type="image/png",
            total_size=4096,
        )
    finally:
        os.umask(old_umask)

    # Non-vacuity: a session was created and its sparse spool file really was
    # pre-allocated to the declared size before we inspect the mode.
    assert session is not None, "create_session did not return a session"
    spool = Path(session.temp_path)
    assert spool.is_file(), "create_session did not create the spool file"
    assert spool.stat().st_size == 4096, "spool file was not pre-allocated"

    mode = stat.S_IMODE(spool.stat().st_mode)
    assert mode == 0o600, f"chunked upload spool file is not private: {oct(mode)}"

    dir_mode = stat.S_IMODE(spool.parent.stat().st_mode)
    assert dir_mode == 0o700, (
        f"chunked upload spool directory is not private: {oct(dir_mode)}"
    )
