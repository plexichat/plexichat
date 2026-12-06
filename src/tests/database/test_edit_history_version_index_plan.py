"""Query-plan and result-parity guards for the edit-history version index (030).

``EditHistoryRepository.get_by_message`` reads the newest versions of one
message with a bounded LIMIT::

    SELECT ... FROM msg_edit_history
    WHERE message_id = ? ORDER BY version_number DESC LIMIT ?

and ``get_latest_version`` asks for ``MAX(version_number)`` of one message on
every edit. ``msg_edit_history`` only has single-column equality indexes on
``message_id`` and ``editor_id``, so the planner found the rows through the
message index but then materialised a temporary B-tree over the message's whole
history before the LIMIT could apply (``USE TEMP B-TREE FOR ORDER BY``), and the
MAX aggregate scanned every version. These tests drive the real repository
against an in-memory SQLite database, read ``EXPLAIN QUERY PLAN`` for the SQL it
actually issues, and also check the authoritative schema a fresh install
builds. They fail when the index disappears, when a plan regresses to a
temporary sort, when adding it changes the rows a query returns, or when it
steals the editor lookup the other index already serves.
"""

import importlib.util
import sqlite3
from pathlib import Path

import pytest

import src.core.migrations.migrations as pkg
from src.core.messaging.repositories.edit_history import EditHistoryRepository
from src.core.security.hardening import require_identifier

INDEX_NAME = "idx_msg_edit_history_message_version"
HOT_MESSAGE_ID = 42
HISTORY_LIMIT = 200

# Minimal stand-in for the real table: only the columns the repository reads.
TABLE_DDL = (
    "CREATE TABLE msg_edit_history ("
    "id INTEGER PRIMARY KEY, message_id INTEGER NOT NULL, "
    "editor_id INTEGER NOT NULL, old_content TEXT NOT NULL, "
    "old_content_encrypted TEXT, edit_timestamp INTEGER NOT NULL, "
    "version_number INTEGER NOT NULL)"
)

# The "before" state: the indexes the messaging schema defines for this table
# apart from the new composite one. This is what an already-migrated
# deployment runs with.
BASELINE_INDEX_DDL = (
    "CREATE INDEX idx_msg_edit_history_message ON msg_edit_history(message_id)",
    "CREATE INDEX idx_msg_edit_history_editor ON msg_edit_history(editor_id)",
)

# A different hot filter must keep its own index; the new leading-message_id
# index must not steal it.
EDITOR_FILTER_QUERY = "SELECT * FROM msg_edit_history WHERE editor_id = ?"
EDITOR_FILTER_PARAMS = (8,)


def _load_migration():
    path = Path(pkg.__file__).parent / "030_edit_history_version_index.py"
    spec = importlib.util.spec_from_file_location(
        "migration_030_edit_history_version_index", path
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Db:
    """Minimal db facade: the migration only calls ``execute``."""

    def __init__(self, conn):
        self.conn = conn

    def begin_transaction(self):
        import contextlib

        return contextlib.nullcontext(self)

    def rollback(self):
        pass

    def commit(self):
        pass

    def execute(self, sql, params=None):
        return self.conn.execute(sql, params or ())


class _RecordingDB:
    """Minimal DB facade that records every statement the repository issues."""

    def __init__(self, conn):
        self._conn = conn
        self.queries = []

    def fetch_all(self, query, params=()):
        self.queries.append((query, tuple(params or ())))
        cursor = self._conn.execute(query, params or ())
        columns = [column[0] for column in cursor.description]
        return [dict(zip(columns, row)) for row in cursor.fetchall()]

    def fetch_one(self, query, params=()):
        self.queries.append((query, tuple(params or ())))
        cursor = self._conn.execute(query, params or ())
        row = cursor.fetchone()
        if row is None:
            return None
        columns = [column[0] for column in cursor.description]
        return dict(zip(columns, row))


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


@pytest.fixture
def baseline_db():
    conn = _make_db(with_indexes=False)
    yield conn
    conn.close()


def _plan(conn, query, params):
    return "\n".join(
        row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + query, params)
    )


def _seed(conn):
    """Give one message a long history and spread versions over many others.

    A realistically populated table is required: on a handful of rows a plain
    scan is legitimately cheapest and the plan assertions would be flaky.
    """
    rows = []
    next_id = 1
    for version in range(1, 3001):
        rows.append(
            (next_id, HOT_MESSAGE_ID, 7, f"old {version}", None, version, version)
        )
        next_id += 1
    for message_id in range(1000, 1100):
        for version in range(1, 21):
            rows.append((next_id, message_id, 7, f"x{version}", None, version, version))
            next_id += 1
    # A few rows from a second editor so the editor lookup stays selective and
    # its own index remains the planner's choice.
    for version in range(1, 6):
        rows.append((next_id, 5000, 8, f"other {version}", None, version, version))
        next_id += 1
    conn.executemany(
        "INSERT INTO msg_edit_history "
        "(id, message_id, editor_id, old_content, old_content_encrypted, "
        "edit_timestamp, version_number) VALUES (?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.execute("ANALYZE")
    conn.commit()


def _issue_history_read(conn):
    """Run the real repository read and return the SQL it issued."""
    db = _RecordingDB(conn)
    EditHistoryRepository(db).get_by_message(HOT_MESSAGE_ID, limit=HISTORY_LIMIT)
    return db.queries[-1]


def _issue_latest_version_read(conn):
    db = _RecordingDB(conn)
    EditHistoryRepository(db).get_latest_version(HOT_MESSAGE_ID)
    return db.queries[-1]


class TestEditHistoryVersionIndex:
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
            assert (
                f"CREATE INDEX IF NOT EXISTS {name}\n    ON {definition}"
                in SCHEMA_SQLITE
            ) or f"CREATE INDEX IF NOT EXISTS {name} ON {definition}" in SCHEMA_SQLITE

    def test_up_is_idempotent(self, indexed_db):
        # CREATE INDEX IF NOT EXISTS must let a re-run (or a fresh install that
        # already created the index via the schema) pass without error.
        _load_migration().up(_Db(indexed_db))

    def test_down_drops_only_migration_index(self, indexed_db):
        _load_migration().down(_Db(indexed_db))
        remaining = {
            row[1]
            for row in indexed_db.execute("PRAGMA index_list('msg_edit_history')")
        }
        assert INDEX_NAME not in remaining
        assert "idx_msg_edit_history_message" in remaining
        assert "idx_msg_edit_history_editor" in remaining

    def test_history_read_plan_uses_composite_index(self, indexed_db):
        _seed(indexed_db)
        query, params = _issue_history_read(indexed_db)
        plan = _plan(indexed_db, query, params)
        assert INDEX_NAME in plan, f"plan:\n{plan}"
        assert "SCAN " not in plan, f"hot query regressed to a full scan:\n{plan}"
        assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
            f"hot query regressed to a temporary sort:\n{plan}"
        )

    def test_latest_version_plan_uses_composite_index(self, indexed_db):
        _seed(indexed_db)
        query, params = _issue_latest_version_read(indexed_db)
        plan = _plan(indexed_db, query, params)
        assert INDEX_NAME in plan, f"plan:\n{plan}"
        assert "SCAN " not in plan, f"MAX regressed to a full scan:\n{plan}"

    def test_baseline_history_read_sorts_without_composite_index(self, baseline_db):
        # Before migration 030 the message index finds the rows but the planner
        # materialises a temporary B-tree to order them. This is the
        # must-fail-before state the new index removes.
        _seed(baseline_db)
        query, params = _issue_history_read(baseline_db)
        plan = _plan(baseline_db, query, params)
        assert "USE TEMP B-TREE FOR ORDER BY" in plan, f"plan:\n{plan}"
        assert INDEX_NAME not in plan

    def test_baseline_latest_version_scans_message_history(self, baseline_db):
        _seed(baseline_db)
        query, params = _issue_latest_version_read(baseline_db)
        plan = _plan(baseline_db, query, params)
        assert "idx_msg_edit_history_message" in plan, f"plan:\n{plan}"
        assert INDEX_NAME not in plan

    def test_editor_lookup_keeps_its_index(self, indexed_db):
        _seed(indexed_db)
        plan = _plan(indexed_db, EDITOR_FILTER_QUERY, EDITOR_FILTER_PARAMS)
        assert "idx_msg_edit_history_editor" in plan, f"plan:\n{plan}"
        assert INDEX_NAME not in plan, (
            f"new index stole a query served by idx_msg_edit_history_editor:\n{plan}"
        )

    def test_results_parity(self):
        # Adding an index must not change which rows come back or their order.
        baseline = _make_db(with_indexes=False)
        indexed = _make_db(with_indexes=True)
        try:
            _seed(baseline)
            _seed(indexed)
            before = EditHistoryRepository(_RecordingDB(baseline)).get_by_message(
                HOT_MESSAGE_ID, limit=HISTORY_LIMIT
            )
            after = EditHistoryRepository(_RecordingDB(indexed)).get_by_message(
                HOT_MESSAGE_ID, limit=HISTORY_LIMIT
            )
            assert before == after
            assert len(before) == HISTORY_LIMIT
            # Newest versions retained, returned ascending.
            assert before[0]["version_number"] == 3000 - HISTORY_LIMIT + 1
            assert before[-1]["version_number"] == 3000
            assert EditHistoryRepository(_RecordingDB(baseline)).get_latest_version(
                HOT_MESSAGE_ID
            ) == EditHistoryRepository(_RecordingDB(indexed)).get_latest_version(
                HOT_MESSAGE_ID
            )
        finally:
            baseline.close()
            indexed.close()

    def test_real_schema_history_read_avoids_temp_btree(self):
        """Must-fail-before guard: build the DB exactly as a fresh install does."""
        from src.core.database.core.schema_splitter import split_sql_statements
        from src.core.messaging.schema import SCHEMA_SQLITE

        conn = sqlite3.connect(":memory:")
        try:
            for statement in split_sql_statements(SCHEMA_SQLITE):
                conn.execute(statement)
            _seed(conn)
            query, params = _issue_history_read(conn)
            plan = _plan(conn, query, params)
            assert INDEX_NAME in plan, f"fresh-install plan:\n{plan}"
            assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
                f"fresh install still sorts edit history through a temp B-tree:\n{plan}"
            )
        finally:
            conn.close()
