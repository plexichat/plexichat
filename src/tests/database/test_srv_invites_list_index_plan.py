"""Query-plan and result-parity guards for the invite-list index (036).

``InviteOpsMixin.get_invites`` reads one server's live invites newest-first,
paged::

    SELECT * FROM srv_invites WHERE server_id = ? AND revoked = 0
    ORDER BY created_at DESC LIMIT ? OFFSET ?

``srv_invites`` only had single-column indexes on ``code``, ``server_id`` and
``channel_id``, so the planner sought the server's rows, filtered ``revoked``
row by row, then materialised a temporary B-tree to sort every match
(``USE TEMP B-TREE FOR ORDER BY``) before returning the first page. Expired
but unrevoked rows are never reaped, so that sort grows without bound. These
tests apply the real migration to an in-memory SQLite database, read
``EXPLAIN QUERY PLAN`` for the hot query, check result parity, and verify the
authoritative schema a fresh install builds. Measured on 20,000 interleaved
rows, ten 20-row pages drop from ~9.6 ms through the temp sort to ~0.6 ms
through the composite index.

They fail when the index disappears, when the plan regresses to a temporary
sort, when adding it changes the rows a query returns, or when it steals the
code lookup the unique index already serves.
"""

import importlib.util
import sqlite3
from pathlib import Path

import pytest

import src.core.migrations.migrations as pkg
from src.core.security.hardening import require_identifier

INDEX_NAME = "idx_srv_invites_server_revoked_created"

# Minimal stand-in for the real table: only the columns the hot queries touch.
TABLE_DDL = (
    "CREATE TABLE srv_invites ("
    "id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE, "
    "server_id INTEGER NOT NULL, channel_id INTEGER NOT NULL, "
    "inviter_id INTEGER NOT NULL, max_age INTEGER DEFAULT 86400, "
    "max_uses INTEGER DEFAULT 0, uses INTEGER DEFAULT 0, "
    "temporary INTEGER DEFAULT 0, created_at INTEGER NOT NULL, "
    "expires_at INTEGER, revoked INTEGER DEFAULT 0)"
)

# The "before" state: the exact indexes the servers schema defines for this
# table apart from the new composite one.
BASELINE_INDEX_DDL = (
    "CREATE INDEX idx_srv_invites_code ON srv_invites(code)",
    "CREATE INDEX idx_srv_invites_server ON srv_invites(server_id)",
    "CREATE INDEX idx_srv_invites_channel ON srv_invites(channel_id)",
)

# InviteOpsMixin.get_invites: equality filters, newest-first, paged (and the
# unbounded internal-caller variant without LIMIT).
LIST_QUERY = (
    "SELECT * FROM srv_invites WHERE server_id = ? AND revoked = 0 "
    "ORDER BY created_at DESC LIMIT ? OFFSET ?"
)
LIST_PARAMS = (7, 20, 20)
UNBOUNDED_QUERY = (
    "SELECT * FROM srv_invites WHERE server_id = ? AND revoked = 0 "
    "ORDER BY created_at DESC"
)
UNBOUNDED_PARAMS = (7,)

# The invite redeem lookup must keep its unique code index.
CODE_QUERY = "SELECT * FROM srv_invites WHERE code = ? AND revoked = 0"
CODE_PARAMS = ("code7",)


def _load_migration():
    path = (
        Path(pkg.__file__).parent
        / "036_srv_invites_server_revoked_created_index.py"
    )
    spec = importlib.util.spec_from_file_location(
        "migration_036_srv_invites_server_revoked_created_index", path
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
    """Interleave servers, revoked flags and creation times.

    A realistically populated table is needed: on a handful of rows a full
    scan plus sort is legitimately cheaper and the plan assertion would be
    flaky. ``created_at`` is shuffled (stride coprime with the row count) so
    insertion order cannot masquerade as sorted order.
    """
    conn.executemany(
        "INSERT INTO srv_invites "
        "(id, code, server_id, channel_id, inviter_id, created_at, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        [
            (
                i,
                f"code{i}",
                (i % 25) + 1,
                i % 500,
                i % 300,
                100000 + ((i * 7919) % 200000),
                1 if i % 3 == 0 else 0,
            )
            for i in range(1, 20001)
        ],
    )
    conn.execute("ANALYZE")
    conn.commit()


class TestSrvInvitesListIndex:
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

    def test_down_drops_only_migration_index(self, indexed_db):
        _load_migration().down(_Db(indexed_db))
        remaining = {
            row[1] for row in indexed_db.execute("PRAGMA index_list('srv_invites')")
        }
        assert INDEX_NAME not in remaining
        assert "idx_srv_invites_server" in remaining
        assert "idx_srv_invites_code" in remaining
        assert "sqlite_autoindex_srv_invites_1" in remaining

    @pytest.mark.parametrize(
        "query,params",
        [(LIST_QUERY, LIST_PARAMS), (UNBOUNDED_QUERY, UNBOUNDED_PARAMS)],
    )
    def test_plan_uses_composite_index(self, indexed_db, query, params):
        _seed(indexed_db)
        plan = _plan(indexed_db, query, params)
        assert INDEX_NAME in plan, f"plan:\n{plan}"
        assert "SCAN srv_invites" not in plan, (
            f"hot query regressed to a full scan:\n{plan}"
        )
        assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
            f"hot query regressed to a temporary sort:\n{plan}"
        )

    @pytest.mark.parametrize(
        "query,params",
        [(LIST_QUERY, LIST_PARAMS), (UNBOUNDED_QUERY, UNBOUNDED_PARAMS)],
    )
    def test_baseline_sorts_without_composite_index(self, query, params):
        # Before migration 036 the single-column server_id index finds the
        # rows but the planner materialises a temporary B-tree to order them.
        # This is the must-fail-before state the new index removes.
        conn = _make_db(with_indexes=False)
        try:
            _seed(conn)
            plan = _plan(conn, query, params)
            assert "USE TEMP B-TREE FOR ORDER BY" in plan, f"plan:\n{plan}"
            assert INDEX_NAME not in plan
        finally:
            conn.close()

    def test_code_lookup_keeps_its_index(self, indexed_db):
        _seed(indexed_db)
        plan = _plan(indexed_db, CODE_QUERY, CODE_PARAMS)
        assert "sqlite_autoindex_srv_invites_1" in plan, (
            f"expected the unique code index:\n{plan}"
        )
        assert INDEX_NAME not in plan, (
            f"new index stole the code lookup:\n{plan}"
        )

    @pytest.mark.parametrize(
        "query,params",
        [(LIST_QUERY, LIST_PARAMS), (UNBOUNDED_QUERY, UNBOUNDED_PARAMS)],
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

    def test_real_schema_invite_list_avoids_temp_btree(self):
        """Must-fail-before guard: build the DB exactly as a fresh install does."""
        from src.core.database.core.schema_splitter import split_sql_statements
        from src.core.servers.schema import SCHEMA

        conn = sqlite3.connect(":memory:")
        try:
            for statement in split_sql_statements(SCHEMA):
                conn.execute(statement)
            _seed(conn)
            plan = _plan(conn, LIST_QUERY, LIST_PARAMS)
            assert INDEX_NAME in plan, f"fresh-install plan:\n{plan}"
            assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
                f"fresh install still sorts invites through a temp B-tree:\n{plan}"
            )
        finally:
            conn.close()
