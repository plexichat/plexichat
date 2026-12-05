"""Query-plan and result-parity guards for the session user index (015).

Every live-session read filters ``auth_sessions`` by ``user_id`` with a
``revoked = 0`` predicate: the per-user session cap on login, the session list,
bulk hydration and DSAR collection. With no index on ``user_id`` the planner
full-scans the whole sessions table. These tests apply the real migration to an
in-memory SQLite database, read ``EXPLAIN QUERY PLAN`` for the hot queries and
also check the authoritative schema a fresh install builds. They fail when the
index disappears, when a plan regresses to a full scan, when adding the index
changes the rows a query returns, or when it steals a filter another index
serves.
"""

import importlib.util
import sqlite3
from pathlib import Path

import pytest

import src.core.migrations.migrations as pkg
from src.core.security.hardening import require_identifier

INDEX_NAME = "idx_auth_sessions_user_revoked"

# Minimal stand-in for the real table: only the columns the hot queries touch.
TABLE_DDL = (
    "CREATE TABLE auth_sessions ("
    "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, token_hash TEXT NOT NULL, "
    "device_id INTEGER, ip_index TEXT, ua_index TEXT, "
    "created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, "
    "last_activity INTEGER NOT NULL, revoked INTEGER DEFAULT 0)"
)

# The "before" state: the exact indexes the auth schema defines for this table
# apart from the new composite one. This is what an already-migrated deployment
# runs with.
BASELINE_INDEX_DDL = (
    "CREATE INDEX idx_auth_sessions_token ON auth_sessions(token_hash)",
    "CREATE INDEX idx_auth_sessions_ip_index ON auth_sessions(ip_index)",
)

# Each hot query paired with concrete params, so the same query drives both the
# EXPLAIN and the result-parity checks.
VERIFY_QUERIES = {
    "active_count": (
        "SELECT COUNT(*) AS c FROM auth_sessions WHERE user_id = ? AND revoked = 0",
        (1,),
    ),
    "list_sessions": (
        "SELECT * FROM auth_sessions WHERE user_id = ? AND revoked = 0",
        (1,),
    ),
    "bulk_sessions": (
        "SELECT * FROM auth_sessions WHERE user_id IN (?, ?, ?) AND revoked = 0",
        (1, 2, 3),
    ),
}

# The eviction candidate query is also served by the index's user seek, but it
# keeps a sort on last_activity, so it is verified separately from the three
# sort-free queries above.
EVICTION_QUERY = (
    "SELECT id FROM auth_sessions WHERE user_id = ? AND revoked = 0 "
    "AND id != ? ORDER BY last_activity ASC, id ASC LIMIT ?"
)
EVICTION_PARAMS = (1, 99, 5)

TOKEN_LOOKUP_QUERY = "SELECT * FROM auth_sessions WHERE token_hash = ?"
TOKEN_LOOKUP_PARAMS = ("tok1",)
IP_LOOKUP_QUERY = "SELECT * FROM auth_sessions WHERE ip_index = ?"
IP_LOOKUP_PARAMS = ("ip1",)


def _load_migration():
    path = Path(pkg.__file__).parent / "015_session_user_revoked_index.py"
    spec = importlib.util.spec_from_file_location("migration_015_session_user", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Db:
    def begin_transaction(self):
        import contextlib

        return contextlib.nullcontext(self)

    def rollback(self):
        pass

    def commit(self):
        pass

    """Minimal db facade: the migration only calls ``execute``."""

    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, params=None):
        return self.conn.execute(sql)


def _make_db(with_indexes):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(TABLE_DDL)
    for ddl in BASELINE_INDEX_DDL:
        conn.execute(ddl)
    if with_indexes:
        _load_migration().up(_Db(conn))
    return conn


@pytest.fixture
def indexed_db():
    conn = _make_db(with_indexes=True)
    yield conn
    conn.close()


def _plan(conn, query, params):
    return "\n".join(
        row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + query, params)
    )


def _seed(conn):
    """Insert sessions for many users with interleaved revoked flags.

    A realistically populated table keeps the planner's cost model on the
    index side of every hot query, including the ``user_id IN (...)`` bulk
    read; on a six-row table a full scan is legitimately cheaper and the plan
    assertion would be flaky.
    """
    rows = [
        (
            i,
            (i % 20) + 1,
            f"tok{i}",
            f"ip{i}",
            f"ua{i}",
            100 + i,
            9999,
            100 + i,
            0 if i % 3 else 1,
        )
        for i in range(1, 161)
    ]
    conn.executemany(
        "INSERT INTO auth_sessions "
        "(id, user_id, token_hash, ip_index, ua_index, created_at, expires_at, "
        "last_activity, revoked) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.execute("ANALYZE")
    conn.commit()


_ALL_CASES = [(name, sql, params) for name, (sql, params) in VERIFY_QUERIES.items()]


class TestSessionUserIndex:
    def test_index_definitions_are_static_identifiers(self):
        migration = _load_migration()
        covered = {(name, table, cols) for name, table, cols in migration.INDEXES}
        assert len(covered) == len(migration.INDEXES)
        for name, table, columns in migration.INDEXES:
            require_identifier(name, "index name")
            require_identifier(table, "table name")
            assert columns, f"{name} must define at least one column"
            for col in columns:
                require_identifier(col, "column name")

    def test_index_matches_schema_definition(self):
        # The migration that retrofits existing databases must not drift from
        # the authoritative schema definition used for fresh installs.
        from src.core.auth.schema import SCHEMA_SQLITE

        migration = _load_migration()
        for name, table, columns in migration.INDEXES:
            definition = f"{table}({', '.join(columns)})"
            assert f"CREATE INDEX IF NOT EXISTS {name}\n    ON {definition}" in (
                SCHEMA_SQLITE
            ) or f"CREATE INDEX IF NOT EXISTS {name} ON {definition}" in (SCHEMA_SQLITE)

    def test_up_is_idempotent(self, indexed_db):
        # CREATE INDEX IF NOT EXISTS must let a re-run (or a fresh install that
        # already created the index via the schema) pass without error.
        _load_migration().up(_Db(indexed_db))

    @pytest.mark.parametrize(
        "case_name,sql,params", _ALL_CASES, ids=[name for name, _, _ in _ALL_CASES]
    )
    def test_plan_uses_composite_index(self, indexed_db, case_name, sql, params):
        _seed(indexed_db)
        plan = _plan(indexed_db, sql, params)
        assert INDEX_NAME in plan, f"case {case_name} plan:\n{plan}"
        assert "SCAN " not in plan, f"{case_name} regressed to a full scan:\n{plan}"
        assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
            f"{case_name} regressed to a temporary sort:\n{plan}"
        )

    def test_eviction_query_uses_index_seek(self, indexed_db):
        # The eviction query still sorts by last_activity, but the user/revoked
        # predicates must at least drive a narrow index seek, never a full scan.
        _seed(indexed_db)
        plan = _plan(indexed_db, EVICTION_QUERY, EVICTION_PARAMS)
        assert INDEX_NAME in plan, f"plan:\n{plan}"
        assert "SCAN auth_sessions" not in plan, f"full scan regressed:\n{plan}"

    @pytest.mark.parametrize(
        "case_name,sql,params", _ALL_CASES, ids=[name for name, _, _ in _ALL_CASES]
    )
    def test_baseline_full_scans_without_index(self, case_name, sql, params):
        # Before migration 015 no index on user_id exists, so every live-session
        # read full-scans the whole sessions table.
        conn = _make_db(with_indexes=False)
        try:
            _seed(conn)
            plan = _plan(conn, sql, params)
            assert "SCAN auth_sessions" in plan, f"{case_name} plan:\n{plan}"
            assert INDEX_NAME not in plan
        finally:
            conn.close()

    def test_other_filters_keep_their_indexes(self, indexed_db):
        _seed(indexed_db)
        token_plan = _plan(indexed_db, TOKEN_LOOKUP_QUERY, TOKEN_LOOKUP_PARAMS)
        assert "idx_auth_sessions_token" in token_plan, token_plan
        ip_plan = _plan(indexed_db, IP_LOOKUP_QUERY, IP_LOOKUP_PARAMS)
        assert "idx_auth_sessions_ip_index" in ip_plan, ip_plan
        for plan in (token_plan, ip_plan):
            assert INDEX_NAME not in plan, (
                f"new index stole a query served by an existing index:\n{plan}"
            )

    @pytest.mark.parametrize(
        "case_name,sql,params", _ALL_CASES, ids=[name for name, _, _ in _ALL_CASES]
    )
    def test_results_parity(self, case_name, sql, params):
        # Adding an index must not change which rows come back or their order.
        baseline = _make_db(with_indexes=False)
        indexed = _make_db(with_indexes=True)
        try:
            _seed(baseline)
            _seed(indexed)
            # None of the hot queries declares ORDER BY, so an index may change
            # their implicit row order. Compare as sets of rows: the guarantee
            # that matters is that adding the index returns exactly the same rows.
            before = sorted(tuple(r) for r in baseline.execute(sql, params))
            after = sorted(tuple(r) for r in indexed.execute(sql, params))
            assert before == after
            assert before, "parity check needs at least one row to be meaningful"
        finally:
            baseline.close()
            indexed.close()

    def test_real_schema_session_lookup_avoids_full_scan(self):
        """Must-fail-before guard: build the DB exactly as a fresh install does.

        Before the index is added to the authoritative auth schema, the planner
        full-scans ``auth_sessions``. Adding the index to the schema (mirrored by
        migration 015) turns it into a narrow index seek. This test fails on the
        unmodified codebase and passes once the schema carries the index.
        """
        from src.core.auth.schema import SCHEMA_SQLITE
        from src.core.database.core.schema_splitter import split_sql_statements

        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        try:
            for statement in split_sql_statements(SCHEMA_SQLITE):
                conn.execute(statement)
            _seed(conn)
            sql, params = VERIFY_QUERIES["active_count"]
            plan = _plan(conn, sql, params)
            assert INDEX_NAME in plan, f"fresh-install plan:\n{plan}"
            assert "SCAN auth_sessions" not in plan, (
                f"fresh install still full-scans auth_sessions:\n{plan}"
            )
        finally:
            conn.close()
