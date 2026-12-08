"""Query-plan guard for the ``media_files.checksum`` lookups.

Deduplication and reference canonicalisation resolve media rows by checksum:

* ``src/core/messaging/repositories/attachment.py`` maps a client-supplied
  attachment checksum back to the uploaded media object when the metadata
  carries no explicit ``file_id``;
* ``src/core/media/_files.py::_shared_checksums`` asks which of an erased
  user's checksums another user still owns;
* the media reference-guard triggers join ``msg_attachments`` rows against
  ``media_files`` on the same column.

``media_files`` only grows (soft-deleted rows are retained), and the column
had no index, so each of those equality probes was a full table scan. These
tests build the authoritative media schema, read ``EXPLAIN QUERY PLAN`` for
the real query shapes and pin that the checksum index serves them, while the
existing filename / uploader / quota paths keep their own indexes and results
are unchanged.
"""

import sqlite3

import pytest

from src.core.database.core.schema_splitter import split_sql_statements
from src.core.media.schema import SCHEMA

INDEX_NAME = "idx_media_files_checksum"
FILENAME_INDEX = "idx_media_files_filename"
UPLOADED_BY_INDEX = "idx_media_files_uploaded_by"

# Query shapes copied from the live callers:
#   src/core/messaging/repositories/attachment.py::_reject_locked_media_reference
#   src/core/media/_files.py::_shared_checksums
ATTACHMENT_QUERY = "SELECT id FROM media_files WHERE checksum = ? AND deleted = 0"
ATTACHMENT_PARAMS = ("checksum-7",)
SHARED_CHECKSUM_QUERY = (
    "SELECT DISTINCT checksum FROM media_files "
    "WHERE uploaded_by != ? AND checksum IN (?, ?, ?)"
)
SHARED_CHECKSUM_PARAMS = (3, "checksum-7", "checksum-11", "checksum-13")

# Other hot media_files reads; the new checksum index must not change them.
SERVE_QUERY = (
    "SELECT id, storage_backend, storage_path, content_type, original_filename, "
    "scan_status FROM media_files WHERE filename = ? AND deleted = 0"
)
SERVE_PARAMS = ("uploads/ab/f1.bin",)
USER_PAGE_QUERY = (
    "SELECT id, filename FROM media_files WHERE uploaded_by = ? AND deleted = 0 "
    "ORDER BY id DESC LIMIT ? OFFSET ?"
)
USER_PAGE_PARAMS = (3, 20, 0)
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
                # Duplicate checksums on purpose: identical content uploaded
                # more than once is exactly why this lookup cannot assume a
                # single row.
                f"checksum-{i % 37}",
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


class TestMediaChecksumIndexPlan:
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
            (ATTACHMENT_QUERY, ATTACHMENT_PARAMS),
            (SHARED_CHECKSUM_QUERY, SHARED_CHECKSUM_PARAMS),
        ],
    )
    def test_checksum_lookups_seek_instead_of_scanning(
        self, indexed_conn, query, params
    ):
        plan = _plan(indexed_conn, query, params)
        assert INDEX_NAME in plan, f"plan:\n{plan}"
        assert "SCAN media_files" not in plan, f"full scan regressed:\n{plan}"

    @pytest.mark.parametrize(
        "query,params",
        [
            (ATTACHMENT_QUERY, ATTACHMENT_PARAMS),
            (SHARED_CHECKSUM_QUERY, SHARED_CHECKSUM_PARAMS),
        ],
    )
    def test_without_the_index_the_same_lookup_scans(self, query, params):
        # Must-fail-before state: this is what every checksum lookup did
        # before the index existed.
        conn = _build_conn(with_index=False)
        try:
            _seed(conn)
            plan = _plan(conn, query, params)
        finally:
            conn.close()
        assert "SCAN media_files" in plan, f"plan:\n{plan}"

    @pytest.mark.parametrize(
        "query,params,expected_index",
        [
            (SERVE_QUERY, SERVE_PARAMS, FILENAME_INDEX),
            (USER_PAGE_QUERY, USER_PAGE_PARAMS, UPLOADED_BY_INDEX),
            (QUOTA_QUERY, QUOTA_PARAMS, "idx_media_files_quota_usage"),
        ],
    )
    def test_existing_paths_keep_their_index(
        self, indexed_conn, query, params, expected_index
    ):
        plan = _plan(indexed_conn, query, params)
        assert expected_index in plan, f"plan:\n{plan}"
        assert INDEX_NAME not in plan, f"checksum index stole this plan:\n{plan}"

    @pytest.mark.parametrize(
        "query,params",
        [
            (ATTACHMENT_QUERY, ATTACHMENT_PARAMS),
            (SHARED_CHECKSUM_QUERY, SHARED_CHECKSUM_PARAMS),
            (SERVE_QUERY, SERVE_PARAMS),
            (USER_PAGE_QUERY, USER_PAGE_PARAMS),
            (QUOTA_QUERY, QUOTA_PARAMS),
        ],
    )
    def test_results_are_identical_with_and_without_the_index(self, query, params):
        baseline = _build_conn(with_index=False)
        indexed = _build_conn()
        try:
            _seed(baseline)
            _seed(indexed)
            # Row order is not part of these lookups' contract (an index can
            # change the visit order), so compare them as multisets.
            before = sorted(tuple(row) for row in baseline.execute(query, params))
            after = sorted(tuple(row) for row in indexed.execute(query, params))
        finally:
            baseline.close()
            indexed.close()
        assert before == after
        assert before, "parity check needs at least one matching row"

    def test_attachment_lookup_still_returns_every_duplicate(self, indexed_conn):
        # A deduplicated upload leaves several media_files rows sharing one
        # checksum; the indexed lookup must return all of them, not the first.
        expected = [
            tuple(row)
            for row in indexed_conn.execute(ATTACHMENT_QUERY, ATTACHMENT_PARAMS)
        ]
        assert len(expected) > 1, "seed must contain duplicate checksums"
