"""Query-plan and result-parity guards for the participant-list index (027).

``ParticipantRepository.get_all_by_conversation`` reads a conversation's
participants ordered by join time::

    SELECT * FROM msg_participants WHERE conversation_id = ? ORDER BY joined_at

The list is read on the typing, presence and broadcast fan-out paths, not just
when a member panel opens. ``msg_participants`` only had equality indexes on
``conversation_id`` (alone and paired with ``user_id``), so the planner sought
one conversation and then materialised a temporary B-tree to order it
(``USE TEMP B-TREE FOR ORDER BY``) on every read. These tests apply the real
migration to an in-memory SQLite database, read ``EXPLAIN QUERY PLAN`` for the
hot query and also check the authoritative schema a fresh install builds. They
fail when the index disappears, when the plan regresses to a temporary sort,
when adding it changes the rows a query returns, or when it steals the lookup
and fan-out probes other indexes already serve.
"""

import importlib.util
import sqlite3
from pathlib import Path

import pytest

import src.core.migrations.migrations as pkg
from src.core.security.hardening import require_identifier

INDEX_NAME = "idx_msg_participants_conv_joined"

# Minimal stand-in for the real table: only the columns the hot queries touch.
TABLE_DDL = (
    "CREATE TABLE msg_participants ("
    "id INTEGER PRIMARY KEY, conversation_id INTEGER NOT NULL, "
    "user_id INTEGER NOT NULL, role TEXT NOT NULL DEFAULT 'member', "
    "joined_at INTEGER NOT NULL, last_read_message_id INTEGER, "
    "UNIQUE(conversation_id, user_id))"
)

# The "before" state: the indexes the messaging schema defines for this table
# apart from the new composite one. This is what an already-migrated
# deployment runs with.
BASELINE_INDEX_DDL = (
    "CREATE INDEX idx_msg_participants_conv ON msg_participants(conversation_id)",
    "CREATE INDEX idx_msg_participants_user ON msg_participants(user_id)",
    "CREATE INDEX idx_msg_participants_conv_user "
    "ON msg_participants(conversation_id, user_id)",
    "CREATE INDEX idx_msg_participants_last_read "
    "ON msg_participants(conversation_id, user_id, last_read_message_id)",
)

# ParticipantRepository.get_all_by_conversation: equality filter, ordered by
# join time, no LIMIT. Concrete params drive both EXPLAIN and parity checks.
LIST_QUERY = (
    "SELECT * FROM msg_participants WHERE conversation_id = ? ORDER BY joined_at"
)
LIST_PARAMS = (7,)

# Other hot reads must keep their own indexes; the new leading-conversation_id
# index must not steal them.
LOOKUP_QUERY = (
    "SELECT * FROM msg_participants WHERE conversation_id = ? AND user_id = ?"
)
LOOKUP_PARAMS = (7, 9)
IDS_QUERY = (
    "SELECT user_id FROM msg_participants WHERE conversation_id = ? LIMIT ? OFFSET ?"
)
IDS_PARAMS = (7, 100, 0)
UPDATE_QUERY = (
    "UPDATE msg_participants SET last_read_message_id = ? "
    "WHERE conversation_id = ? AND user_id = ?"
)
UPDATE_PARAMS = (11, 7, 9)


def _load_migration():
    path = Path(pkg.__file__).parent / "027_participant_list_joined_index.py"
    spec = importlib.util.spec_from_file_location(
        "migration_027_participant_list_joined_index", path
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
        return self.conn.execute(sql, params or ())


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
    """Interleave conversations and join times so the cost model keeps the index.

    A realistically populated table is needed: on a handful of rows a full scan
    plus sort is legitimately cheaper and the plan assertion would be flaky.
    """
    conn.executemany(
        "INSERT INTO msg_participants "
        "(id, conversation_id, user_id, role, joined_at) VALUES (?, ?, ?, ?, ?)",
        [
            (i, (i % 50) + 1, i, "admin" if i % 10 == 0 else "member", 1000 + i)
            for i in range(1, 2001)
        ],
    )
    conn.execute("ANALYZE")
    conn.commit()


class TestParticipantListIndex:
    def test_index_definition_is_static_identifiers(self):
        migration = _load_migration()
        covered = {(name, table, cols) for name, table, cols in migration.INDEXES}
        assert len(covered) == len(migration.INDEXES)
        assert {name for name, _table, _cols in migration.INDEXES} == {INDEX_NAME}
        for name, table, columns in migration.INDEXES:
            require_identifier(name, "index name")
            require_identifier(table, "table name")
            assert columns, f"{name} must define at least one column"
            for col in columns:
                require_identifier(col, "column name")

    def test_index_matches_schema_definition(self):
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
        # already created the index via the schema) pass without error.
        _load_migration().up(_Db(indexed_db))

    def test_down_drops_only_migration_index(self, indexed_db):
        _load_migration().down(_Db(indexed_db))
        remaining = {
            row[1]
            for row in indexed_db.execute("PRAGMA index_list('msg_participants')")
        }
        assert INDEX_NAME not in remaining
        assert "idx_msg_participants_conv_user" in remaining
        assert "sqlite_autoindex_msg_participants_1" in remaining

    def test_plan_uses_composite_index(self, indexed_db):
        _seed(indexed_db)
        plan = _plan(indexed_db, LIST_QUERY, LIST_PARAMS)
        assert INDEX_NAME in plan, f"plan:\n{plan}"
        assert "SCAN " not in plan, f"hot query regressed to a full scan:\n{plan}"
        assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
            f"hot query regressed to a temporary sort:\n{plan}"
        )

    def test_baseline_sorts_without_composite_index(self):
        # Before migration 027 the equality index finds the rows but the
        # planner materialises a temporary B-tree to order them. This is the
        # must-fail-before state the new index removes.
        conn = _make_db(with_indexes=False)
        try:
            _seed(conn)
            plan = _plan(conn, LIST_QUERY, LIST_PARAMS)
            assert "USE TEMP B-TREE FOR ORDER BY" in plan, f"plan:\n{plan}"
            assert INDEX_NAME not in plan
        finally:
            conn.close()

    def test_other_indexes_are_not_stolen(self, indexed_db):
        _seed(indexed_db)
        lookup_plan = _plan(indexed_db, LOOKUP_QUERY, LOOKUP_PARAMS)
        assert "sqlite_autoindex_msg_participants_1" in lookup_plan, (
            f"expected the conversation/user unique index:\n{lookup_plan}"
        )
        ids_plan = _plan(indexed_db, IDS_QUERY, IDS_PARAMS)
        assert "idx_msg_participants_conv_user" in ids_plan, (
            f"expected idx_msg_participants_conv_user:\n{ids_plan}"
        )
        update_plan = _plan(indexed_db, UPDATE_QUERY, UPDATE_PARAMS)
        assert "sqlite_autoindex_msg_participants_1" in update_plan, (
            f"expected the conversation/user unique index:\n{update_plan}"
        )

    def test_results_parity(self):
        # Adding an index must not change which rows come back or their order.
        baseline = _make_db(with_indexes=False)
        indexed = _make_db(with_indexes=True)
        try:
            _seed(baseline)
            _seed(indexed)
            before = [tuple(r) for r in baseline.execute(LIST_QUERY, LIST_PARAMS)]
            after = [tuple(r) for r in indexed.execute(LIST_QUERY, LIST_PARAMS)]
            assert before == after
            assert before, "parity check needs at least one row to be meaningful"
        finally:
            baseline.close()
            indexed.close()

    def test_real_schema_participant_list_avoids_temp_btree(self):
        """Must-fail-before guard: build the DB exactly as a fresh install does."""
        from src.core.database.core.schema_splitter import split_sql_statements
        from src.core.messaging.schema import SCHEMA_SQLITE

        conn = sqlite3.connect(":memory:")
        try:
            for statement in split_sql_statements(SCHEMA_SQLITE):
                conn.execute(statement)
            _seed(conn)
            plan = _plan(conn, LIST_QUERY, LIST_PARAMS)
            assert INDEX_NAME in plan, f"fresh-install plan:\n{plan}"
            assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
                f"fresh install still sorts participants through a temp B-tree:\n{plan}"
            )
        finally:
            conn.close()
