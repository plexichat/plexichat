"""Query-plan and result-parity guards for the bookmark-list indexes (019).

``BookmarkService.list_bookmarks`` reads a user's bookmarks newest-first,
optionally narrowed to one conversation. ``user_bookmarks`` only had
single-column indexes, so the planner sought the equality filter and then
materialised a temporary B-tree to order every list read
(``USE TEMP B-TREE FOR ORDER BY``). These tests apply the real migration to an
in-memory SQLite database, read ``EXPLAIN QUERY PLAN`` for both hot queries and
also check the authoritative schema a fresh install builds. They fail when the
indexes disappear, when either plan regresses to a temporary sort, when adding
them changes the rows a query returns, or when they steal the count and
existence probes that other indexes already serve.
"""

import importlib.util
import sqlite3
from pathlib import Path

import pytest

import src.core.migrations.migrations as pkg
from src.core.security.hardening import require_identifier

INDEX_NAMES = (
    "idx_bookmark_user_created",
    "idx_bookmark_user_conv_created",
)

# Minimal stand-in for the real table: only the columns the hot queries touch.
TABLE_DDL = (
    "CREATE TABLE user_bookmarks ("
    "id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, message_id INTEGER NOT NULL, "
    "conversation_id INTEGER NOT NULL, label TEXT, created_at INTEGER NOT NULL, "
    "UNIQUE(user_id, message_id))"
)

# The "before" state: the exact indexes the messaging schema defines for this
# table apart from the new composite ones. This is what an already-migrated
# deployment runs with.
BASELINE_INDEX_DDL = (
    "CREATE INDEX idx_bookmark_user ON user_bookmarks(user_id)",
    "CREATE INDEX idx_bookmark_message ON user_bookmarks(message_id)",
    "CREATE INDEX idx_bookmark_conv ON user_bookmarks(conversation_id)",
)

# BookmarkService.list_bookmarks: equality filters, newest-first with a limit.
# Concrete params drive both EXPLAIN and the parity checks.
USER_LIST_QUERY = (
    "SELECT * FROM user_bookmarks WHERE user_id = ? ORDER BY created_at DESC LIMIT ?"
)
USER_LIST_PARAMS = (3, 50)
CONV_LIST_QUERY = (
    "SELECT * FROM user_bookmarks WHERE user_id = ? AND conversation_id = ? "
    "ORDER BY created_at DESC LIMIT ?"
)
CONV_LIST_PARAMS = (3, 4, 50)

# Other hot reads must keep their own indexes; the new leading-user_id indexes
# must not steal them.
COUNT_QUERY = "SELECT COUNT(*) FROM user_bookmarks WHERE user_id = ?"
COUNT_PARAMS = (3,)
EXISTS_QUERY = "SELECT 1 FROM user_bookmarks WHERE user_id = ? AND message_id = ?"
EXISTS_PARAMS = (3, 10)


def _load_migration():
    path = Path(pkg.__file__).parent / "019_bookmark_list_indexes.py"
    spec = importlib.util.spec_from_file_location(
        "migration_019_bookmark_list_indexes", path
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
    """Interleave users and conversations so the cost model keeps the indexes.

    A realistically populated table is needed: on a handful of rows a full scan
    plus sort is legitimately cheaper and the plan assertion would be flaky.
    """
    conn.executemany(
        "INSERT INTO user_bookmarks "
        "(id, user_id, message_id, conversation_id, label, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        [
            (
                i,
                (i % 20) + 1,
                i,
                (i % 7) + 1,
                "label",
                1000 + (i * 13) % 500,
            )
            for i in range(1, 501)
        ],
    )
    conn.execute("ANALYZE")
    conn.commit()


class TestBookmarkListIndexes:
    def test_index_definitions_are_static_identifiers(self):
        migration = _load_migration()
        covered = {(name, table, cols) for name, table, cols in migration.INDEXES}
        assert len(covered) == len(migration.INDEXES)
        assert {name for name, _table, _cols in migration.INDEXES} == set(INDEX_NAMES)
        for name, table, columns in migration.INDEXES:
            require_identifier(name, "index name")
            require_identifier(table, "table name")
            assert columns, f"{name} must define at least one column"
            for col in columns:
                require_identifier(col, "column name")

    def test_indexes_match_schema_definition(self):
        # The migration that retrofits existing databases must not drift from
        # the authoritative schema definition used for fresh installs.
        from src.core.messaging.schema import SCHEMA_SQLITE

        migration = _load_migration()
        for name, table, columns in migration.INDEXES:
            definition = f"{table}({', '.join(columns)})"
            assert f"CREATE INDEX IF NOT EXISTS {name}\n    ON {definition}" in (
                SCHEMA_SQLITE
            ) or f"CREATE INDEX IF NOT EXISTS {name} ON {definition}" in (SCHEMA_SQLITE)

    def test_up_is_idempotent(self, indexed_db):
        # CREATE INDEX IF NOT EXISTS must let a re-run (or a fresh install that
        # already created the indexes via the schema) pass without error.
        _load_migration().up(_Db(indexed_db))

    def test_down_drops_only_migration_indexes(self, indexed_db):
        _load_migration().down(_Db(indexed_db))
        remaining = {
            row[1] for row in indexed_db.execute("PRAGMA index_list('user_bookmarks')")
        }
        assert not set(INDEX_NAMES) & remaining
        assert "idx_bookmark_user" in remaining
        assert "sqlite_autoindex_user_bookmarks_1" in remaining

    @pytest.mark.parametrize(
        "query,params,index_name",
        [
            (USER_LIST_QUERY, USER_LIST_PARAMS, INDEX_NAMES[0]),
            (CONV_LIST_QUERY, CONV_LIST_PARAMS, INDEX_NAMES[1]),
        ],
    )
    def test_plan_uses_composite_index(self, indexed_db, query, params, index_name):
        _seed(indexed_db)
        plan = _plan(indexed_db, query, params)
        assert index_name in plan, f"plan:\n{plan}"
        assert "SCAN " not in plan, f"hot query regressed to a full scan:\n{plan}"
        assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
            f"hot query regressed to a temporary sort:\n{plan}"
        )

    @pytest.mark.parametrize(
        "query,params",
        [
            (USER_LIST_QUERY, USER_LIST_PARAMS),
            (CONV_LIST_QUERY, CONV_LIST_PARAMS),
        ],
    )
    def test_baseline_sorts_without_composite_index(self, query, params):
        # Before migration 019 the single-column equality index finds the rows
        # but the planner materialises a temporary B-tree to order them. This is
        # the must-fail-before state the new indexes remove.
        conn = _make_db(with_indexes=False)
        try:
            _seed(conn)
            plan = _plan(conn, query, params)
            assert "USE TEMP B-TREE FOR ORDER BY" in plan, f"plan:\n{plan}"
            assert not set(INDEX_NAMES) & set(plan.split())
        finally:
            conn.close()

    def test_other_indexes_are_not_stolen(self, indexed_db):
        _seed(indexed_db)
        count_plan = _plan(indexed_db, COUNT_QUERY, COUNT_PARAMS)
        assert "idx_bookmark_user" in count_plan, (
            f"expected idx_bookmark_user:\n{count_plan}"
        )
        exists_plan = _plan(indexed_db, EXISTS_QUERY, EXISTS_PARAMS)
        assert "sqlite_autoindex_user_bookmarks_1" in exists_plan, (
            f"expected the user/message unique index:\n{exists_plan}"
        )

    @pytest.mark.parametrize(
        "query,params",
        [
            (USER_LIST_QUERY, USER_LIST_PARAMS),
            (CONV_LIST_QUERY, CONV_LIST_PARAMS),
        ],
    )
    def test_results_parity(self, query, params):
        # Adding an index must not change which rows come back or their order.
        baseline = _make_db(with_indexes=False)
        indexed = _make_db(with_indexes=True)
        try:
            _seed(baseline)
            _seed(indexed)
            before = [tuple(r) for r in baseline.execute(query, params)]
            after = [tuple(r) for r in indexed.execute(query, params)]
            assert before == after
            assert before, "parity check needs at least one row to be meaningful"
        finally:
            baseline.close()
            indexed.close()

    @pytest.mark.parametrize(
        "query,params,index_name",
        [
            (USER_LIST_QUERY, USER_LIST_PARAMS, INDEX_NAMES[0]),
            (CONV_LIST_QUERY, CONV_LIST_PARAMS, INDEX_NAMES[1]),
        ],
    )
    def test_real_schema_bookmark_list_avoids_temp_btree(
        self, query, params, index_name
    ):
        """Must-fail-before guard: build the DB exactly as a fresh install does.

        Before the indexes are added to the authoritative messaging schema, the
        planner seeks an equality index and sorts through a temporary B-tree.
        Adding the indexes to the schema (mirrored by migration 019) serves the
        filter and the order in one ordered scan.
        """
        from src.core.database.core.schema_splitter import split_sql_statements
        from src.core.messaging.schema import SCHEMA_SQLITE

        conn = sqlite3.connect(":memory:")
        try:
            for statement in split_sql_statements(SCHEMA_SQLITE):
                conn.execute(statement)
            _seed(conn)
            plan = _plan(conn, query, params)
            assert index_name in plan, f"fresh-install plan:\n{plan}"
            assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
                f"fresh install still sorts bookmarks through a temp B-tree:\n{plan}"
            )
        finally:
            conn.close()
