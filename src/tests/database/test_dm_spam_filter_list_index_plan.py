"""Query-plan and result-parity guards for the DM-spam filter-list index (018).

The antispam detector reads ``dm_spam_filters`` on every direct message through
a ``user_id``/``enabled`` filter, ordered by ``created_at ASC, id ASC``. The
table only had single-column indexes, so the planner sought the user rows and
then materialised a temporary B-tree to sort every list read
(``USE TEMP B-TREE FOR ORDER BY``). These tests apply the real migration to an
in-memory SQLite database, read ``EXPLAIN QUERY PLAN`` for the hot query and
also check the authoritative schema a fresh install builds. They fail when the
index disappears, when the plan regresses to a temporary sort, when adding the
index changes the rows a query returns, or when it steals a filter another
index already serves.
"""

import importlib.util
import sqlite3
from pathlib import Path

import pytest

import src.core.migrations.migrations as pkg
from src.core.security.hardening import require_identifier

INDEX_NAME = "idx_dm_spam_filters_user_enabled_created"

# Minimal stand-in for the real table: only the columns the hot query and the
# schema/runtime indexes touch.
TABLE_DDL = (
    "CREATE TABLE dm_spam_filters ("
    "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, target_user_id INTEGER, "
    "pattern TEXT, filter_type TEXT NOT NULL, action TEXT NOT NULL, "
    "threshold INTEGER NOT NULL, window_seconds INTEGER NOT NULL, "
    "enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, "
    "updated_at INTEGER NOT NULL)"
)

# The "before" state: the exact indexes the DM-spam schema defines for this
# table apart from the new composite one. This is what an already-migrated
# deployment runs with.
BASELINE_INDEX_DDL = (
    "CREATE INDEX idx_dm_spam_user ON dm_spam_filters(user_id)",
    "CREATE INDEX idx_dm_spam_target ON dm_spam_filters(target_user_id)",
)

# AntispamDetector._get_user_filters: enabled filters of a recipient, in a
# deterministic created_at/id order. Concrete params drive both the EXPLAIN
# and the parity checks.
FILTER_LIST_QUERY = (
    "SELECT * FROM dm_spam_filters WHERE user_id = ? AND enabled = 1 "
    "ORDER BY created_at ASC, id ASC"
)
FILTER_LIST_PARAMS = (3,)

# A different hot filter (per-target lookup) must keep its own index; the new
# leading-user_id index must not steal it.
TARGET_QUERY = "SELECT * FROM dm_spam_filters WHERE target_user_id = ?"
TARGET_PARAMS = (7,)


def _load_migration():
    path = Path(pkg.__file__).parent / "018_dm_spam_filter_list_index.py"
    spec = importlib.util.spec_from_file_location(
        "migration_018_dm_spam_filter_list_index", path
    )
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
    """Insert filters for many users with interleaved enabled flags and times.

    A realistically populated table keeps the planner's cost model on the
    index side; on a handful of rows a full scan plus sort is legitimately
    cheaper and the plan assertion would be flaky.
    """
    rows = []
    for i in range(1, 401):
        target = None if i % 4 else (i % 10) + 1
        rows.append(
            (
                i,
                (i % 20) + 1,
                target,
                f"pattern-{i}",
                f"type-{i}",
                "warn",
                5,
                60,
                0 if i % 3 == 0 else 1,
                1000 + (i * 17) % 500,
                2000 + i,
            )
        )
    conn.executemany(
        "INSERT INTO dm_spam_filters "
        "(id, user_id, target_user_id, pattern, filter_type, action, threshold, "
        "window_seconds, enabled, created_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.execute("ANALYZE")
    conn.commit()


class TestDmSpamFilterListIndex:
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
        from src.core.dmspam.schema import SCHEMA

        migration = _load_migration()
        for name, table, columns in migration.INDEXES:
            definition = f"{table}({', '.join(columns)})"
            assert f"CREATE INDEX IF NOT EXISTS {name}\n    ON {definition}" in (
                SCHEMA
            ) or f"CREATE INDEX IF NOT EXISTS {name} ON {definition}" in (SCHEMA)

    def test_up_is_idempotent(self, indexed_db):
        # CREATE INDEX IF NOT EXISTS must let a re-run (or a fresh install that
        # already created the index via the schema) pass without error.
        _load_migration().up(_Db(indexed_db))

    def test_plan_uses_composite_index(self, indexed_db):
        _seed(indexed_db)
        plan = _plan(indexed_db, FILTER_LIST_QUERY, FILTER_LIST_PARAMS)
        assert INDEX_NAME in plan, f"plan:\n{plan}"
        assert "SCAN " not in plan, f"hot query regressed to a full scan:\n{plan}"
        assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
            f"hot query regressed to a temporary sort:\n{plan}"
        )

    def test_baseline_sorts_without_composite_index(self):
        # Before migration 018 the single-column user index finds the rows but
        # the planner materialises a temporary B-tree to order them. This is the
        # must-fail-before state the new index removes.
        conn = _make_db(with_indexes=False)
        try:
            _seed(conn)
            plan = _plan(conn, FILTER_LIST_QUERY, FILTER_LIST_PARAMS)
            assert "USE TEMP B-TREE FOR ORDER BY" in plan, f"plan:\n{plan}"
            assert INDEX_NAME not in plan
        finally:
            conn.close()

    def test_target_filter_keeps_its_index(self, indexed_db):
        _seed(indexed_db)
        plan = _plan(indexed_db, TARGET_QUERY, TARGET_PARAMS)
        assert "idx_dm_spam_target" in plan, f"expected idx_dm_spam_target:\n{plan}"
        assert INDEX_NAME not in plan, (
            f"new index stole a query served by idx_dm_spam_target:\n{plan}"
        )

    def test_results_parity(self):
        # Adding an index must not change which rows come back or their order.
        baseline = _make_db(with_indexes=False)
        indexed = _make_db(with_indexes=True)
        try:
            _seed(baseline)
            _seed(indexed)
            before = [
                tuple(r)
                for r in baseline.execute(FILTER_LIST_QUERY, FILTER_LIST_PARAMS)
            ]
            after = [
                tuple(r) for r in indexed.execute(FILTER_LIST_QUERY, FILTER_LIST_PARAMS)
            ]
            assert before == after
            assert before, "parity check needs at least one row to be meaningful"
        finally:
            baseline.close()
            indexed.close()

    def test_real_schema_filter_list_avoids_temp_btree(self):
        """Must-fail-before guard: build the DB exactly as a fresh install does.

        Before the index is added to the authoritative DM-spam schema, the
        planner seeks the user index and sorts through a temporary B-tree.
        Adding the index to the schema (mirrored by migration 018) serves the
        filter and the order in one ordered scan. This test fails on the
        unmodified codebase and passes once the schema carries the index.
        """
        from src.core.database.core.schema_splitter import split_sql_statements
        from src.core.dmspam.schema import SCHEMA

        conn = sqlite3.connect(":memory:")
        try:
            for statement in split_sql_statements(SCHEMA):
                conn.execute(statement)
            _seed(conn)
            plan = _plan(conn, FILTER_LIST_QUERY, FILTER_LIST_PARAMS)
            assert INDEX_NAME in plan, f"fresh-install plan:\n{plan}"
            assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
                f"fresh install still sorts filters through a temp B-tree:\n{plan}"
            )
        finally:
            conn.close()
