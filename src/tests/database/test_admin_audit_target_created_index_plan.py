"""Query-plan and row/order parity guards for the target/created_at audit index.

The admin audit-log list and export filter by ``target_type`` and page
newest-first. Before migration 015 the only target index is
``(target_type, target_id)``: it finds the matching rows but the planner
materialises a temporary B-tree to order them by ``created_at`` on every page.
The composite ``(target_type, created_at)`` index serves the page in one
ordered seek. These tests apply the real migration and assert both the plan
shape and that returned rows/order are unchanged.
"""

import importlib.util
import sqlite3
from pathlib import Path

import pytest

import src.core.migrations.migrations as pkg
from src.core.security.hardening import require_identifier


TABLE_DDL = (
    "CREATE TABLE admin_audit_log (id INTEGER PRIMARY KEY, admin_id INTEGER NOT NULL, "
    "action TEXT NOT NULL, target_type TEXT, target_id INTEGER, target_user_id INTEGER, "
    "details TEXT, ip_address TEXT, user_agent TEXT, "
    "status TEXT NOT NULL DEFAULT 'success', created_at INTEGER NOT NULL)",
)

# The pre-015 state of an already-migrated deployment.
BASELINE_INDEX_DDL = (
    "CREATE INDEX idx_admin_audit_admin ON admin_audit_log(admin_id)",
    "CREATE INDEX idx_admin_audit_admin_created ON admin_audit_log(admin_id, created_at)",
    "CREATE INDEX idx_admin_audit_action ON admin_audit_log(action)",
    "CREATE INDEX idx_admin_audit_action_created ON admin_audit_log(action, created_at)",
    "CREATE INDEX idx_admin_audit_target ON admin_audit_log(target_type, target_id)",
    "CREATE INDEX idx_admin_audit_created ON admin_audit_log(created_at)",
    "CREATE INDEX idx_admin_audit_status ON admin_audit_log(status)",
    "CREATE INDEX idx_admin_audit_created_status_action "
    "ON admin_audit_log(created_at, status, action)",
)

INDEX_NAME = "idx_admin_audit_target_created"

TARGET_LIST_QUERY = (
    "SELECT id, admin_id, action, target_type, target_id, status, created_at "
    "FROM admin_audit_log WHERE target_type = ? ORDER BY created_at DESC LIMIT ?"
)
TARGET_LIST_BOUNDED_QUERY = (
    "SELECT id, admin_id, action, target_type, target_id, status, created_at "
    "FROM admin_audit_log WHERE target_type = ? AND created_at >= ? "
    "ORDER BY created_at DESC LIMIT ?"
)
TARGET_EXPORT_QUERY = (
    "SELECT id, admin_id, action, target_type, target_id, status, created_at "
    "FROM admin_audit_log WHERE target_type = ? "
    "ORDER BY created_at DESC, id DESC LIMIT ?"
)
STATUS_QUERY = (
    "SELECT id FROM admin_audit_log WHERE status = ? ORDER BY created_at DESC LIMIT ?"
)
ADMIN_QUERY = (
    "SELECT id FROM admin_audit_log WHERE admin_id = ? ORDER BY created_at DESC LIMIT ?"
)
ACTION_QUERY = (
    "SELECT id FROM admin_audit_log WHERE action = ? ORDER BY created_at DESC LIMIT ?"
)
TARGET_ID_QUERY = (
    "SELECT id FROM admin_audit_log WHERE target_type = ? AND target_id = ? LIMIT ?"
)


def _load_migration():
    # Version 015 is the session-user index; this migration was renumbered to
    # 022 so the tracker cannot see two 015 entries with different checksums.
    path = Path(pkg.__file__).parent / "022_admin_audit_target_created_index.py"
    spec = importlib.util.spec_from_file_location(
        "migration_022_admin_audit_target_index", path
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


def _make_db(with_index):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    for ddl in (*TABLE_DDL, *BASELINE_INDEX_DDL):
        conn.execute(ddl)
    if with_index:
        _load_migration().up(_Db(conn))
    return conn


@pytest.fixture
def indexed_db():
    conn = _make_db(with_index=True)
    yield conn
    conn.close()


def _plan(conn, query, params):
    return "\n".join(
        row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + query, params)
    )


def _seed(conn):
    """Interleave target types and timestamps so ordering is meaningful."""
    rows = []
    for i in range(200):
        target_type = ("user", "server", "channel")[i % 3]
        status = "success" if i % 3 else "failed"
        rows.append(
            (
                i + 1,
                7 if i % 2 else 8,
                f"user.update.{i}",
                target_type,
                (i * 7) % 11,
                status,
                1000 + ((i * 37) % 200),
            )
        )
    conn.executemany(
        "INSERT INTO admin_audit_log "
        "(id, admin_id, action, target_type, target_id, status, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        rows,
    )
    conn.commit()


class TestAdminAuditTargetCreatedIndex:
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
        # The migration must not drift from the authoritative fresh-install schema.
        from src.core.admin.schema import SCHEMA

        migration = _load_migration()
        for name, table, columns in migration.INDEXES:
            definition = f"{table}({', '.join(columns)})"
            assert f"CREATE INDEX IF NOT EXISTS {name} ON {definition}" in SCHEMA

    def test_up_is_idempotent(self, indexed_db):
        _load_migration().up(_Db(indexed_db))

    def test_down_drops_index(self, indexed_db):
        migration = _load_migration()
        migration.down(_Db(indexed_db))
        names = {
            row[0]
            for row in indexed_db.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index'"
            )
        }
        assert INDEX_NAME not in names

    def test_baseline_sort_needs_temp_b_tree(self):
        conn = _make_db(with_index=False)
        try:
            _seed(conn)
            plan = _plan(conn, TARGET_LIST_QUERY, ("user", 25))
            assert INDEX_NAME not in plan, f"plan:\n{plan}"
            assert "idx_admin_audit_target" in plan, f"plan:\n{plan}"
            assert "USE TEMP B-TREE FOR ORDER BY" in plan, f"plan:\n{plan}"
        finally:
            conn.close()

    @pytest.mark.parametrize(
        "query,params",
        [
            (TARGET_LIST_QUERY, ("user", 25)),
            (TARGET_LIST_BOUNDED_QUERY, ("user", 1050, 25)),
            (TARGET_EXPORT_QUERY, ("server", 25)),
        ],
    )
    def test_indexed_plan_is_an_ordered_seek(self, indexed_db, query, params):
        _seed(indexed_db)
        plan = _plan(indexed_db, query, params)
        assert INDEX_NAME in plan, f"plan:\n{plan}"
        assert "USE TEMP B-TREE" not in plan, f"plan:\n{plan}"

    @pytest.mark.parametrize(
        "query,params,expected_index",
        [
            (STATUS_QUERY, ("success", 20), "idx_admin_audit_status"),
            (ADMIN_QUERY, (7, 20), "idx_admin_audit_admin_created"),
            (ACTION_QUERY, ("user.update.1", 20), "idx_admin_audit_action_created"),
            (TARGET_ID_QUERY, ("user", 7, 20), "idx_admin_audit_target"),
        ],
    )
    def test_other_filters_keep_their_index(
        self, indexed_db, query, params, expected_index
    ):
        _seed(indexed_db)
        plan = _plan(indexed_db, query, params)
        assert expected_index in plan, f"expected {expected_index} in plan:\n{plan}"
        assert INDEX_NAME not in plan, (
            f"new index stole a query served by {expected_index}:\n{plan}"
        )

    @pytest.mark.parametrize(
        "query,params",
        [
            (TARGET_LIST_QUERY, ("user", 25)),
            (TARGET_LIST_BOUNDED_QUERY, ("user", 1050, 25)),
            (TARGET_EXPORT_QUERY, ("server", 25)),
        ],
    )
    def test_results_and_order_parity(self, query, params):
        # Adding the index must not change which rows come back or their order.
        baseline = _make_db(with_index=False)
        indexed = _make_db(with_index=True)
        try:
            _seed(baseline)
            _seed(indexed)
            before = [tuple(r) for r in baseline.execute(query, params)]
            after = [tuple(r) for r in indexed.execute(query, params)]
            assert before == after
            assert len(after) > 0, "parity check needs returned rows"
            assert len(after) == params[-1], "page size must be preserved"
            keys = [(r[6], r[0]) for r in after]
            assert keys == sorted(keys, reverse=True), "newest-first order must hold"
        finally:
            baseline.close()
            indexed.close()
