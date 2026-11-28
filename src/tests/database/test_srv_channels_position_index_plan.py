"""Query-plan and result-parity guards for the channel-list index (016).

An index is only useful if the planner actually picks it. These tests apply the
real migration to an in-memory SQLite database and read ``EXPLAIN QUERY PLAN``
for the hot channel-list query it is meant to serve. The read is on every
guild/channel view: filter by server_id + deleted, order by position. They fail
when the index disappears, when the plan regresses to a temporary sort B-tree,
when adding the index changes the rows a query returns, or when the new index
steals a query another index already serves.
"""

import importlib.util
import sqlite3
from pathlib import Path

import pytest

import src.core.migrations.migrations as pkg
from src.core.security.hardening import require_identifier

# Minimal stand-in for the real table: only the columns the hot queries touch.
TABLE_DDL = (
    "CREATE TABLE srv_channels ("
    "id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, name TEXT NOT NULL, "
    "channel_type TEXT NOT NULL DEFAULT 'text', category_id INTEGER, "
    "position INTEGER DEFAULT 0, conversation_id INTEGER, "
    "created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, "
    "deleted INTEGER DEFAULT 0)"
)

# The "before" state: the exact indexes the servers schema defines for this
# table. This is what an already-migrated deployment runs with.
BASELINE_INDEX_DDL = (
    "CREATE INDEX idx_srv_channels_server ON srv_channels(server_id)",
    "CREATE INDEX idx_srv_channels_category ON srv_channels(category_id)",
    "CREATE INDEX idx_srv_channels_conversation ON srv_channels(conversation_id)",
    "CREATE INDEX idx_srv_channels_deleted ON srv_channels(deleted)",
)

# The channel list (ChannelHandler.get_channels -> _get_channels_cached), with
# and without the optional channel-type filter.
CHANNEL_LIST_QUERY = (
    "SELECT * FROM srv_channels WHERE server_id = ? AND deleted = 0 ORDER BY position"
)
CHANNEL_LIST_PARAMS = (1,)

CHANNEL_TYPE_QUERY = (
    "SELECT * FROM srv_channels WHERE server_id = ? AND deleted = 0 "
    "AND channel_type = ? ORDER BY position"
)
CHANNEL_TYPE_PARAMS = (2, "text")

# A different hot filter must keep its own index; the new leading-server_id
# index must not steal it.
CONVERSATION_FILTER_QUERY = "SELECT * FROM srv_channels WHERE conversation_id = ?"
CONVERSATION_FILTER_PARAMS = (7,)

INDEX_NAME = "idx_srv_channels_server_deleted_position"


def _load_migration():
    path = Path(pkg.__file__).parent / "016_srv_channels_position_index.py"
    spec = importlib.util.spec_from_file_location(
        "migration_016_srv_channels_position_index", path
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
    """Interleave positions across many servers/deleted flags/channel types."""
    conn.executemany(
        "INSERT INTO srv_channels "
        "(id, server_id, name, channel_type, position, conversation_id, "
        "created_at, updated_at, deleted) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                i,
                (i % 20) + 1,
                f"channel-{i}",
                "text" if i % 2 else "voice",
                (i * 7) % 50,
                i % 11,
                1000,
                1000,
                0 if i % 9 else 1,
            )
            for i in range(1, 1001)
        ],
    )
    conn.execute("ANALYZE")
    conn.commit()


class TestServerChannelPositionIndex:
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
        from src.core.servers.schema import SCHEMA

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

    @pytest.mark.parametrize(
        "query,params",
        [
            (CHANNEL_LIST_QUERY, CHANNEL_LIST_PARAMS),
            (CHANNEL_TYPE_QUERY, CHANNEL_TYPE_PARAMS),
        ],
    )
    def test_plan_uses_composite_index(self, indexed_db, query, params):
        _seed(indexed_db)
        plan = _plan(indexed_db, query, params)
        assert INDEX_NAME in plan, f"plan:\n{plan}"
        assert "SCAN " not in plan, f"hot query regressed to a full scan:\n{plan}"
        assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
            f"hot query regressed to a temporary sort:\n{plan}"
        )

    @pytest.mark.parametrize(
        "query,params",
        [
            (CHANNEL_LIST_QUERY, CHANNEL_LIST_PARAMS),
            (CHANNEL_TYPE_QUERY, CHANNEL_TYPE_PARAMS),
        ],
    )
    def test_baseline_sorts_without_composite_index(self, query, params):
        # Before migration 016 the single-column server_id/deleted indexes find
        # the rows but the planner materialises a temporary B-tree to order
        # them. This is the must-fail-before state the new index removes.
        conn = _make_db(with_indexes=False)
        try:
            _seed(conn)
            plan = _plan(conn, query, params)
            assert "USE TEMP B-TREE FOR ORDER BY" in plan, f"plan:\n{plan}"
            assert INDEX_NAME not in plan
        finally:
            conn.close()

    def test_other_filter_keeps_its_index(self, indexed_db):
        _seed(indexed_db)
        plan = _plan(indexed_db, CONVERSATION_FILTER_QUERY, CONVERSATION_FILTER_PARAMS)
        assert "idx_srv_channels_conversation" in plan, (
            f"expected idx_srv_channels_conversation:\n{plan}"
        )
        assert INDEX_NAME not in plan, (
            f"new index stole a query served by idx_srv_channels_conversation:\n{plan}"
        )

    @pytest.mark.parametrize(
        "query,params",
        [
            (CHANNEL_LIST_QUERY, CHANNEL_LIST_PARAMS),
            (CHANNEL_TYPE_QUERY, CHANNEL_TYPE_PARAMS),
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
