"""Query-plan guard for the ``media_files.filename`` lookups on the serve path.

Every attachment URL is keyed by the stored object basename, so serving a
file, its per-file access check and batch attachment hydration all run
``WHERE filename = ?`` against ``media_files``. That column had no index, so
each of those lookups was a full table scan of a table that only grows
(soft-deleted rows are retained). These tests build the authoritative media
schema, read ``EXPLAIN QUERY PLAN`` for the real query shapes and pin that the
filename index serves them, while the existing ``uploaded_by`` listing paths
keep their own index and results are unchanged.
"""

import sqlite3

import pytest

from src.core.database.core.schema_splitter import split_sql_statements
from src.core.media.schema import SCHEMA

INDEX_NAME = "idx_media_files_filename"
UPLOADED_BY_INDEX = "idx_media_files_uploaded_by"

# Query shapes copied from the live callers:
#   src/api/media_serving.py::_load_servable_metadata (cold serve lookup)
#   src/core/media/_files.py::check_file_access (uploader fast path)
#   src/core/media/_files.py::get_files_by_filenames (batch hydration)
SERVE_QUERY = (
    "SELECT id, storage_backend, storage_path, content_type, original_filename, "
    "scan_status FROM media_files WHERE filename = ? AND deleted = 0"
)
SERVE_PARAMS = ("uploads/ab/f1.bin",)
ACCESS_QUERY = (
    "SELECT id, uploaded_by, checksum FROM media_files "
    "WHERE filename = ? AND deleted = 0"
)
ACCESS_PARAMS = ("uploads/ab/f1.bin",)
BATCH_QUERY = "SELECT * FROM media_files WHERE filename IN (?, ?) AND deleted = 0"
BATCH_PARAMS = ("uploads/ab/f1.bin", "uploads/ab/f2.bin")

# Other hot media_files reads that already have idx_media_files_uploaded_by;
# the new filename index must not change their plan.
USER_PAGE_OFFSET_QUERY = (
    "SELECT id, filename FROM media_files WHERE uploaded_by = ? AND deleted = 0 "
    "ORDER BY id DESC LIMIT ? OFFSET ?"
)
USER_PAGE_OFFSET_PARAMS = (3, 20, 0)
USER_PAGE_KEYSET_QUERY = (
    "SELECT id, filename FROM media_files WHERE uploaded_by = ? AND deleted = 0 "
    "AND id < ? ORDER BY id DESC LIMIT ?"
)
USER_PAGE_KEYSET_PARAMS = (3, 10_000, 20)
QUOTA_QUERY = (
    "SELECT COALESCE(SUM(size), 0) AS used, COUNT(*) AS files "
    "FROM media_files WHERE uploaded_by = ? AND deleted = 0"
)
QUOTA_PARAMS = (3,)


def _build_conn(*, with_index: bool = True) -> sqlite3.Connection:
    """Apply the authoritative media schema to an in-memory database."""
    conn = sqlite3.connect(":memory:")
    for statement in split_sql_statements(SCHEMA):
        if statement.strip():
            conn.execute(statement)
    if not with_index:
        # Reproduce the pre-fix schema: everything else is identical.
        conn.execute(f"DROP INDEX IF EXISTS {INDEX_NAME}")
    return conn


def _seed(conn: sqlite3.Connection, rows: int = 400) -> None:
    """Populate enough rows that the planner's choice is meaningful."""
    conn.executemany(
        "INSERT INTO media_files "
        "(id, filename, original_filename, content_type, size, media_type, "
        " storage_backend, storage_path, checksum, uploaded_by, uploaded_at, deleted) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                i,
                f"uploads/ab/f{i}.bin",
                f"original-{i}.bin",
                "application/octet-stream",
                1024 + i,
                "other",
                "local",
                f"other/2026/01/01/file-{i}.bin",
                f"checksum-{i}",
                (i % 7) + 1,
                1000 + i,
                1 if i % 5 == 0 else 0,
            )
            for i in range(1, rows + 1)
        ],
    )
    conn.execute("ANALYZE")
    conn.commit()


def _plan(conn: sqlite3.Connection, query: str, params: tuple) -> str:
    return "\n".join(
        row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + query, params)
    )


@pytest.fixture
def indexed_conn():
    conn = _build_conn()
    try:
        _seed(conn)
        yield conn
    finally:
        conn.close()


class TestMediaFilenameIndexPlan:
    def test_authoritative_schema_declares_the_index(self):
        conn = _build_conn()
        try:
            names = {row[1] for row in conn.execute("PRAGMA index_list('media_files')")}
        finally:
            conn.close()
        assert INDEX_NAME in names

    @pytest.mark.parametrize(
        "query,params",
        [
            (SERVE_QUERY, SERVE_PARAMS),
            (ACCESS_QUERY, ACCESS_PARAMS),
            (BATCH_QUERY, BATCH_PARAMS),
        ],
    )
    def test_filename_lookups_seek_instead_of_scanning(
        self, indexed_conn, query, params
    ):
        plan = _plan(indexed_conn, query, params)
        assert INDEX_NAME in plan, f"plan:\n{plan}"
        assert "SCAN media_files" not in plan, f"full scan regressed:\n{plan}"

    @pytest.mark.parametrize(
        "query,params",
        [
            (SERVE_QUERY, SERVE_PARAMS),
            (ACCESS_QUERY, ACCESS_PARAMS),
        ],
    )
    def test_without_the_index_the_same_lookup_scans(self, query, params):
        # Must-fail-before state: this is what every serve/access lookup did
        # before the index existed.
        conn = _build_conn(with_index=False)
        try:
            _seed(conn)
            plan = _plan(conn, query, params)
        finally:
            conn.close()
        assert "SCAN media_files" in plan, f"plan:\n{plan}"

    @pytest.mark.parametrize(
        "query,params",
        [
            (USER_PAGE_OFFSET_QUERY, USER_PAGE_OFFSET_PARAMS),
            (USER_PAGE_KEYSET_QUERY, USER_PAGE_KEYSET_PARAMS),
            # QUOTA_QUERY is intentionally absent: the quota aggregates are
            # served by the dedicated partial covering index pinned in
            # test_media_quota_usage_index_plan.py, not by this one.
        ],
    )
    def test_uploaded_by_paths_keep_their_index(self, indexed_conn, query, params):
        plan = _plan(indexed_conn, query, params)
        assert UPLOADED_BY_INDEX in plan, f"plan:\n{plan}"
        assert INDEX_NAME not in plan, f"filename index stole this plan:\n{plan}"

    @pytest.mark.parametrize(
        "query,params",
        [
            (SERVE_QUERY, SERVE_PARAMS),
            (ACCESS_QUERY, ACCESS_PARAMS),
            (BATCH_QUERY, BATCH_PARAMS),
            (USER_PAGE_OFFSET_QUERY, USER_PAGE_OFFSET_PARAMS),
            (QUOTA_QUERY, QUOTA_PARAMS),
        ],
    )
    def test_results_are_identical_with_and_without_the_index(self, query, params):
        baseline = _build_conn(with_index=False)
        indexed = _build_conn()
        try:
            _seed(baseline)
            _seed(indexed)
            before = [tuple(row) for row in baseline.execute(query, params)]
            after = [tuple(row) for row in indexed.execute(query, params)]
        finally:
            baseline.close()
            indexed.close()
        assert before == after
        assert before, "parity check needs at least one matching row"
