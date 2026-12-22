"""Query-plan guard for the participant user/conversation covering index (040).

Message-list visibility, search scoping and the DM/sidebar join all ask the
same question of ``msg_participants``: which conversations does this user
participate in. They filter by ``user_id`` and read only ``conversation_id``.
``idx_msg_participants_user`` finds the rows but each one costs a table lookup
for the projected column; the reverse composite ``(user_id, conversation_id)``
covers both. These tests build the real participant table in SQLite, run the
scope query the repositories construct, and pin the plan: the must-fail-before
baseline is a non-covering user_id search, the migrated database is a covering
search, and the index changes neither the rows nor their order.
"""

import importlib.util
import sqlite3
from pathlib import Path

import pytest

import src.core.migrations.migrations as pkg
from src.core.security.hardening import require_identifier

TABLE_DDL = (
    "CREATE TABLE msg_participants ("
    "id INTEGER PRIMARY KEY, conversation_id INTEGER NOT NULL, "
    "user_id INTEGER NOT NULL, role TEXT NOT NULL DEFAULT 'member', "
    "joined_at INTEGER NOT NULL, last_read_message_id INTEGER, "
    "last_read_at INTEGER, muted INTEGER DEFAULT 0, muted_until INTEGER, "
    "permissions TEXT, nickname TEXT, "
    "UNIQUE(conversation_id, user_id))",
)

# The participant indexes the messaging schema defines before 040 -- the
# "before" state an already-migrated deployment runs with.
BASELINE_INDEX_DDL = (
    "CREATE INDEX idx_msg_participants_conv ON msg_participants(conversation_id)",
    "CREATE INDEX idx_msg_participants_user ON msg_participants(user_id)",
    "CREATE INDEX idx_msg_participants_conv_user "
    "ON msg_participants(conversation_id, user_id)",
    "CREATE INDEX idx_msg_participants_conv_joined "
    "ON msg_participants(conversation_id, joined_at)",
)

# Message-visibility scoping (and search) read the viewer's conversation set
# exactly like this: filter by user_id, project conversation_id.
SCOPE_QUERY = "SELECT conversation_id FROM msg_participants WHERE user_id = ?"

VIEWER_ID = 1
CONVERSATION_COUNT = 10_000
VIEWER_CONVERSATIONS = 1_500
INDEX_NAME = "idx_msg_participants_user_conv"


def _load_migration():
    path = Path(pkg.__file__).parent / "040_participants_user_conversation_index.py"
    spec = importlib.util.spec_from_file_location(
        "migration_040_participants_user_conversation_index", path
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
    """Many conversations, the viewer in a slice spread over the whole id range."""
    rows = []
    pid = 0
    for conv_id in range(1, CONVERSATION_COUNT + 1):
        for member in range(5):
            pid += 1
            rows.append((pid, conv_id, member + 2, 1_700_000_000 + pid))
    step = max(1, CONVERSATION_COUNT // VIEWER_CONVERSATIONS)
    for conv_id in range(1, CONVERSATION_COUNT + 1, step):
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


class TestParticipantUserConversationIndex:
    def test_index_definition_is_static_identifiers(self):
        migration = _load_migration()
        require_identifier(migration.INDEX_NAME, "index name")
        # The DDL carries no interpolation: the columns are fixed literals.
        assert "{" not in migration.INDEX_DDL
        assert migration.INDEX_NAME in migration.INDEX_DDL
        assert "(user_id, conversation_id)" in migration.INDEX_DDL

    def test_index_matches_schema_definition(self):
        # The retrofit migration must not drift from the authoritative schema
        # used for fresh installs.
        from src.core.messaging.schema import SCHEMA_SQLITE

        migration = _load_migration()
        assert migration.INDEX_NAME in SCHEMA_SQLITE
        assert (
            "idx_msg_participants_user_conv\n    ON msg_participants(user_id, conversation_id)"
            in SCHEMA_SQLITE
        )

    def test_up_is_idempotent(self, indexed_db):
        _load_migration().up(_Db(indexed_db))

    def test_down_drops_only_this_index(self, indexed_db):
        migration = _load_migration()
        migration.down(_Db(indexed_db))
        plan = _plan(indexed_db, SCOPE_QUERY, (VIEWER_ID,))
        assert migration.INDEX_NAME not in plan
        # The pre-existing participant indexes are untouched.
        for name in (
            "idx_msg_participants_user",
            "idx_msg_participants_conv",
            "idx_msg_participants_conv_user",
        ):
            assert (
                indexed_db.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'index' AND name = ?",
                    (name,),
                ).fetchone()
                is not None
            )

    def test_scope_query_is_covered_without_sort(self, indexed_db):
        plan = _plan(indexed_db, SCOPE_QUERY, (VIEWER_ID,))
        assert f"COVERING INDEX {INDEX_NAME}" in plan, f"plan:\n{plan}"
        assert "USE TEMP B-TREE" not in plan, f"plan:\n{plan}"

    def test_baseline_scope_query_is_not_covered(self):
        # Must-fail-before state: the planner finds the rows through the
        # single-column user_id index and has to visit the table for every
        # one of them to read conversation_id.
        conn = _make_db(with_index=False)
        try:
            _seed(conn)
            plan = _plan(conn, SCOPE_QUERY, (VIEWER_ID,))
            assert INDEX_NAME not in plan
            assert "USING INDEX idx_msg_participants_user" in plan, f"plan:\n{plan}"
            assert "COVERING INDEX idx_msg_participants_user" not in plan, (
                f"plan:\n{plan}"
            )
        finally:
            conn.close()

    def test_results_parity_and_order(self):
        # Adding an index must not change which rows come back or their order.
        baseline = _make_db(with_index=False)
        indexed = _make_db(with_index=True)
        try:
            _seed(baseline)
            _seed(indexed)
            before = [tuple(r) for r in baseline.execute(SCOPE_QUERY, (VIEWER_ID,))]
            after = [tuple(r) for r in indexed.execute(SCOPE_QUERY, (VIEWER_ID,))]
            assert before == after
            assert len(before) >= VIEWER_CONVERSATIONS, (
                "parity check needs the seeded viewer rows"
            )
        finally:
            baseline.close()
            indexed.close()

    def test_forward_lookup_keeps_its_unique_index(self, indexed_db):
        # The opposite direction (conversation -> user) must stay on the
        # UNIQUE(conversation_id, user_id) autoindex; the new index must not
        # steal it.
        query = (
            "SELECT 1 FROM msg_participants WHERE conversation_id = ? AND user_id = ?"
        )
        plan = _plan(indexed_db, query, (42, VIEWER_ID))
        assert "sqlite_autoindex_msg_participants_1" in plan, f"plan:\n{plan}"
        assert INDEX_NAME not in plan, f"new index stole the forward probe:\n{plan}"
