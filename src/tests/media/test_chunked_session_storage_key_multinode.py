"""Chunked upload session rows must carry a node-agnostic storage key.

``media_upload_sessions`` is a shared DB table. The old implementation wrote
the uploader node's *absolute* temp path into it, so a subsequent chunk or
completion request routed to a different node resolved a path that did not
exist there (and was refused by the temp-dir confinement guard). The row must
hold a relative storage key that each node resolves under its own temp dir.
This test is fully in-process: no real database server, Valkey or sleeps.
"""

import os

import pytest

from src.core.media.chunked import ChunkedUploadManager
from src.core.security.hardening import HardeningViolation


class _InsertResult:
    rowcount = 1


class _SharedDB:
    """In-memory stand-in for the shared sessions table."""

    def __init__(self):
        self.rows = {}
        self.last_params = None

    def fetch_one(self, query, params=()):
        if "COUNT(*)" in query:
            return {"cnt": 0}
        row = self.rows.get(params[0] if params else None)
        if row is None:
            return None
        keys = (
            "id",
            "user_id",
            "filename",
            "content_type",
            "total_size",
            "chunk_size",
            "total_chunks",
            "uploaded_chunks",
            "uploaded_bytes",
            "status",
            "created_at",
            "updated_at",
            "expires_at",
            "temp_path",
            "checksum",
            "received_chunks",
        )
        return dict(zip(keys, row))

    def execute(self, query, params=()):
        if query.lstrip().upper().startswith("INSERT"):
            p = tuple(params)
            self.last_params = p
            self.rows[p[0]] = (
                p[0],
                p[1],
                p[2],
                p[3],
                p[4],
                p[5],
                p[6],
                0,
                0,
                "pending",
                p[7],
                p[8],
                p[9],
                p[10],
                None,
                None,
            )
        return _InsertResult()


def _node(db, root):
    mgr = ChunkedUploadManager(db)
    mgr._temp_dir = os.path.realpath(str(root))
    os.makedirs(mgr._temp_dir, exist_ok=True)
    mgr._validate_total_size = lambda content_type, total_size: True
    return mgr


def test_shared_row_stores_relative_key_not_node_local_path(tmp_path):
    db = _SharedDB()
    node_a = _node(db, tmp_path / "node-a")
    session = node_a.create_session(1, "blob.bin", "application/octet-stream", 8)

    assert session is not None
    # The returned object still has a usable absolute path on this node.
    assert os.path.isabs(session.temp_path)
    assert os.path.isfile(session.temp_path)

    # The value persisted in the SHARED row is only a relative storage key.
    stored = db.last_params[10]
    assert stored == os.path.basename(session.temp_path)
    assert not os.path.isabs(stored)
    assert os.sep not in stored


def test_second_node_resolves_shared_key_inside_its_own_temp_dir(tmp_path):
    db = _SharedDB()
    node_a = _node(db, tmp_path / "node-a")
    node_b = _node(db, tmp_path / "node-b")
    node_a.create_session(1, "blob.bin", "application/octet-stream", 8)
    key = db.last_params[10]

    # Old behaviour fails on node B: node A's absolute path is outside node
    # B's managed temp dir, so the confinement guard refuses it.
    uploader_abs = os.path.realpath(os.path.join(node_a._temp_dir, key))
    with pytest.raises(HardeningViolation):
        node_b._confine_temp_path(uploader_abs)

    # The persisted relative key resolves under node B's own temp dir instead.
    resolved = node_b._confine_temp_path(key)
    assert resolved == os.path.realpath(os.path.join(node_b._temp_dir, key))
    assert os.path.dirname(resolved) == node_b._temp_dir

    # Materialize the blob on node B at that key and confirm reads find it.
    os.makedirs(os.path.dirname(resolved), exist_ok=True)
    with open(resolved, "wb") as fh:
        fh.write(b"12345678")
    with open(node_b._confine_temp_path(key), "rb") as fh:
        assert fh.read() == b"12345678"
