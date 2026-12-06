"""Query-plan guard for the per-user storage-quota aggregates on upload.

Every upload reservation and every quota status read runs
``SUM(size)``/``COUNT(*)`` over ``media_files WHERE uploaded_by = ? AND
deleted = 0`` (see ``StorageQuotaManager.reserve``, ``usage_bytes`` and
``_status_snapshot``). The only uploader index was non-covering and still held
retained soft-deleted rows, so each aggregate walked a user's whole upload
history and fetched ``size``/``deleted`` from the table for every row.

These tests build the authoritative media schema, read ``EXPLAIN QUERY PLAN``
for the real aggregate shapes and pin that the partial covering index answers
them from index entries, while unrelated uploader paths keep the plain index
and results are unchanged.
"""

import sqlite3

import pytest

from src.core.database.core.schema_splitter import split_sql_statements
from src.core.media.schema import SCHEMA

INDEX_NAME = "idx_media_files_quota_usage"
UPLOADED_BY_INDEX = "idx_media_files_uploaded_by"

# Query shapes copied from the live callers:
#   src/core/storage_quota/manager.py::usage_bytes
#   src/core/storage_quota/manager.py::_status_snapshot (two subqueries)
#   src/core/storage_quota/manager.py::_ATOMIC_RESERVE_SQL (usage subquery)
USAGE_QUERY = (
    "SELECT COALESCE(SUM(size), 0) AS used, COUNT(*) AS files "
    "FROM media_files WHERE uploaded_by = ? AND deleted = 0"
)
STATUS_USED_QUERY = (
    "SELECT COALESCE(SUM(size), 0) FROM media_files "
    "WHERE uploaded_by = ? AND deleted = 0"
)
STATUS_COUNT_QUERY = (
    "SELECT COUNT(*) FROM media_files WHERE uploaded_by = ? AND deleted = 0"
)
RESERVE_USAGE_QUERY = (
    "SELECT COALESCE(SUM(size), 0) FROM media_files "
    "WHERE uploaded_by = ? AND deleted = 0"
)
QUOTA_PARAMS = (3,)

# Unrelated media_files reads that use idx_media_files_uploaded_by today; the
# quota index must not steal them (they need columns it does not carry).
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
ERASE_ALL_ROWS_QUERY = (
    "SELECT id, checksum, storage_backend, storage_path FROM media_files "
    "WHERE uploaded_by = ? ORDER BY id"
)
ERASE_ALL_ROWS_PARAMS = (3,)

QUOTA_QUERIES = [
    (USAGE_QUERY, QUOTA_PARAMS),
    (STATUS_USED_QUERY, QUOTA_PARAMS),
    (STATUS_COUNT_QUERY, QUOTA_PARAMS),
    (RESERVE_USAGE_QUERY, QUOTA_PARAMS),
]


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
    return "\n".join(row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + query, params))


@pytest.fixture
def indexed_conn():
    conn = _build_conn()
    try:
        _seed(conn)
        yield conn
    finally:
        conn.close()


class TestStorageQuotaUsageIndexPlan:
    def test_authoritative_schema_declares_a_partial_covering_index(self):
        conn = _build_conn()
        try:
            listed = {
                row[1]: row
                for row in conn.execute("PRAGMA index_list('media_files')")
            }
            assert INDEX_NAME in listed
            # Partial: soft-deleted rows must never enter this index.
            assert listed[INDEX_NAME][4] == 1
            columns = [
                row[2] for row in conn.execute(f"PRAGMA index_info('{INDEX_NAME}')")
            ]
            # size last makes both SUM(size) and COUNT(*) index-only.
            assert columns == ["uploaded_by", "size"]
        finally:
            conn.close()

    @pytest.mark.parametrize("query,params", QUOTA_QUERIES)
    def test_quota_aggregates_are_answered_from_the_covering_index(
        self, indexed_conn, query, params
    ):
        plan = _plan(indexed_conn, query, params)
        assert f"COVERING INDEX {INDEX_NAME}" in plan, f"plan:\n{plan}"
        assert "SCAN media_files" not in plan, f"full scan regressed:\n{plan}"

    @pytest.mark.parametrize("query,params", QUOTA_QUERIES)
    def test_without_the_index_the_same_aggregate_visits_the_table(
        self, query, params
    ):
        # Must-fail-before state: the plain uploader index still has to fetch
        # every retained row (including soft-deleted ones) from the table.
        conn = _build_conn(with_index=False)
        try:
            _seed(conn)
            plan = _plan(conn, query, params)
        finally:
            conn.close()
        assert UPLOADED_BY_INDEX in plan, f"plan:\n{plan}"
        assert "COVERING" not in plan, f"plan:\n{plan}"

    @pytest.mark.parametrize(
        "query,params",
        [
            (USER_PAGE_OFFSET_QUERY, USER_PAGE_OFFSET_PARAMS),
            (USER_PAGE_KEYSET_QUERY, USER_PAGE_KEYSET_PARAMS),
            (ERASE_ALL_ROWS_QUERY, ERASE_ALL_ROWS_PARAMS),
        ],
    )
    def test_unrelated_uploader_paths_keep_the_plain_index(
        self, indexed_conn, query, params
    ):
        plan = _plan(indexed_conn, query, params)
        assert UPLOADED_BY_INDEX in plan, f"plan:\n{plan}"
        assert INDEX_NAME not in plan, f"quota index stole this plan:\n{plan}"

    @pytest.mark.parametrize("query,params", QUOTA_QUERIES)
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
        # The seeded user must own both live and soft-deleted rows, otherwise
        # the parity check would not prove the partial predicate is right.
        assert before and before[0][0], "parity check needs a non-empty aggregate"
