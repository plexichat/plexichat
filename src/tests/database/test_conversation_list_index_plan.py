"""Query-plan guard for the conversation activity expression index (039).

The DM/sidebar list pages a user's conversations newest-activity first, ordered
by ``COALESCE(last_message_at, created_at) DESC, id DESC``. No column index can
serve that expression sort, so SQLite walked the whole conversation table and
materialised a temporary B-tree before applying LIMIT. These tests build the
real messaging tables in SQLite, run the list query the repository constructs,
and pin the plan: the must-fail-before baseline scans and sorts, the migrated
database walks the expression index in page order with no temporary sort, and
the index changes neither the rows nor their order.
"""

import importlib.util
import sqlite3
from pathlib import Path

import pytest

import src.core.migrations.migrations as pkg
from src.core.security.hardening import require_identifier

TABLE_DDL = (
    "CREATE TABLE msg_conversations ("
    "id INTEGER PRIMARY KEY, conversation_type TEXT, name TEXT, "
    "created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, "
    "last_message_at INTEGER, deleted INTEGER DEFAULT 0, metadata TEXT)",
    "CREATE TABLE msg_participants ("
    "id INTEGER PRIMARY KEY, conversation_id INTEGER NOT NULL, "
    "user_id INTEGER NOT NULL, joined_at INTEGER NOT NULL DEFAULT 0)",
)

# The indexes the messaging schema defines for these two tables today -- the
# "before" state an already-migrated deployment runs with. idx_msg_conversations
# _updated is what the planner walks when no index serves the activity order.
BASELINE_INDEX_DDL = (
    "CREATE INDEX idx_msg_conversations_updated ON msg_conversations(updated_at)",
    "CREATE INDEX idx_msg_participants_conv ON msg_participants(conversation_id)",
    "CREATE INDEX idx_msg_participants_user ON msg_participants(user_id)",
    "CREATE INDEX idx_msg_participants_conv_user "
    "ON msg_participants(conversation_id, user_id)",
)

# ConversationRepository.get_user_conversations, verbatim (no cursor).
CONVERSATION_LIST_QUERY = """
    SELECT c.*,
           (SELECT COUNT(*) FROM msg_participants WHERE conversation_id = c.id) AS participant_count
    FROM msg_conversations c
    INNER JOIN msg_participants p ON c.id = p.conversation_id
    WHERE p.user_id = ? AND c.deleted = 0
    ORDER BY COALESCE(c.last_message_at, c.created_at) DESC, c.id DESC
    LIMIT ?
"""
CONVERSATION_LIST_PARAMS = (1, 20)

VIEWER_ID = 1
CONVERSATION_COUNT = 600
INDEX_NAME = "idx_msg_conversations_activity"


def _load_migration():
    path = Path(pkg.__file__).parent / "039_conversation_activity_index.py"
    spec = importlib.util.spec_from_file_location(
        "migration_039_conversation_activity_index", path
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Db:
    """Minimal db facade: the migration only calls ``execute``."""

    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, params=None):
        if params is None:
            return self.conn.execute(sql)
        return self.conn.execute(sql, params)


def _make_db(with_index):
    conn = sqlite3.connect(":memory:")
    for ddl in TABLE_DDL:
        conn.execute(ddl)
    for ddl in BASELINE_INDEX_DDL:
        conn.execute(ddl)
    if with_index:
        _load_migration().up(_Db(conn))
    return conn


def _seed(conn):
    """Many conversations, the viewer in every 20th, activity order != id order."""
    conn.executemany(
        "INSERT INTO msg_conversations "
        "(id, conversation_type, created_at, updated_at, last_message_at, deleted) "
        "VALUES (?, 'dm', ?, ?, ?, 0)",
        [
            (
                i,
                1_600_000_000 + i,
                1_700_000_000 + (i * 7919) % 100_000,
                1_650_000_000 + (i * 104_729) % 100_000 if i % 2 else None,
            )
            for i in range(1, CONVERSATION_COUNT + 1)
        ],
    )
    pid = 0
    rows = []
    for conv_id in range(1, CONVERSATION_COUNT + 1):
        for member in range(5):
            pid += 1
            rows.append((pid, conv_id, member + 2, 1_700_000_000 + pid))
    # The viewer joins every 20th conversation, spread over the whole id range.
    for conv_id in range(20, CONVERSATION_COUNT + 1, 20):
        pid += 1
        rows.append((pid, conv_id, VIEWER_ID, 1_700_000_000 + pid))
    conn.executemany(
        "INSERT INTO msg_participants (id, conversation_id, user_id, joined_at) "
        "VALUES (?, ?, ?, ?)",
        rows,
    )
    conn.execute("ANALYZE")
    conn.commit()


@pytest.fixture
def indexed_db():
    conn = _make_db(with_index=True)
    _seed(conn)
    yield conn
    conn.close()


def _plan(conn, query, params):
    return "\n".join(
        row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + query, params)
    )


class TestConversationActivityIndex:
    def test_index_definition_is_static_identifiers(self):
        migration = _load_migration()
        require_identifier(migration.INDEX_NAME, "index name")
        # The DDL carries no interpolation: the expression and partial clause
        # are fixed literals, so nothing request-derived reaches the statement.
        assert "{" not in migration.INDEX_DDL
        assert migration.INDEX_NAME in migration.INDEX_DDL
        assert "COALESCE(last_message_at, created_at)" in migration.INDEX_DDL
        assert "WHERE deleted = 0" in migration.INDEX_DDL

    def test_index_matches_schema_definition(self):
        # The retrofit migration must not drift from the authoritative schema
        # used for fresh installs.
        from src.core.messaging.schema import SCHEMA_SQLITE

        migration = _load_migration()
        assert migration.INDEX_NAME in SCHEMA_SQLITE
        assert "COALESCE(last_message_at, created_at) DESC, id DESC" in SCHEMA_SQLITE
        assert "WHERE deleted = 0" in SCHEMA_SQLITE

    def test_up_is_idempotent(self, indexed_db):
        _load_migration().up(_Db(indexed_db))

    def test_down_drops_only_this_index(self, indexed_db):
        migration = _load_migration()
        migration.down(_Db(indexed_db))
        plan = _plan(indexed_db, CONVERSATION_LIST_QUERY, CONVERSATION_LIST_PARAMS)
        assert migration.INDEX_NAME not in plan
        # The pre-existing updated_at index is untouched.
        assert (
            indexed_db.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'index' "
                "AND name = 'idx_msg_conversations_updated'"
            ).fetchone()
            is not None
        )

    def test_plan_uses_activity_index_without_sort(self, indexed_db):
        plan = _plan(indexed_db, CONVERSATION_LIST_QUERY, CONVERSATION_LIST_PARAMS)
        assert INDEX_NAME in plan, f"plan:\n{plan}"
        # Walking the activity index in order is the fix; what must be gone is
        # the unrelated updated_at walk and the temporary sort over every match.
        assert "idx_msg_conversations_updated" not in plan, f"plan:\n{plan}"
        assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
            f"conversation list regressed to a temporary sort:\n{plan}"
        )

    def test_baseline_scans_and_sorts_without_activity_index(self):
        # Must-fail-before state: the planner walks all conversations through
        # the updated_at index and sorts every match in a temporary B-tree.
        conn = _make_db(with_index=False)
        try:
            _seed(conn)
            plan = _plan(conn, CONVERSATION_LIST_QUERY, CONVERSATION_LIST_PARAMS)
            assert INDEX_NAME not in plan
            assert "SCAN c" in plan, f"plan:\n{plan}"
            assert "USE TEMP B-TREE FOR ORDER BY" in plan, f"plan:\n{plan}"
        finally:
            conn.close()

    def test_results_parity_and_order(self):
        # Adding an index must not change which rows come back or their order.
        baseline = _make_db(with_index=False)
        indexed = _make_db(with_index=True)
        try:
            _seed(baseline)
            _seed(indexed)
            before = [
                tuple(r)
                for r in baseline.execute(
                    CONVERSATION_LIST_QUERY, CONVERSATION_LIST_PARAMS
                )
            ]
            after = [
                tuple(r)
                for r in indexed.execute(
                    CONVERSATION_LIST_QUERY, CONVERSATION_LIST_PARAMS
                )
            ]
            assert before == after
            assert len(before) == CONVERSATION_LIST_PARAMS[1], (
                "parity check needs a full page to be meaningful"
            )
        finally:
            baseline.close()
            indexed.close()

    def test_updated_at_listing_keeps_its_index(self, indexed_db):
        query = "SELECT * FROM msg_conversations ORDER BY updated_at DESC LIMIT ?"
        plan = _plan(indexed_db, query, (20,))
        assert "idx_msg_conversations_updated" in plan, f"plan:\n{plan}"
        assert INDEX_NAME not in plan, f"new index stole: \n{plan}"
