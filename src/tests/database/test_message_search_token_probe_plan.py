"""Query-plan guards for the token half of conversation message search.

``MessageRepository.search`` matches encrypted messages through the per-token
blind indexes in ``msg_message_tokens``. It used to ask, for every candidate
message, a correlated count query::

    (SELECT COUNT(DISTINCT t.token_index) FROM msg_message_tokens t
     WHERE t.message_id = m.id AND t.token_index IN (?, ...)) = ?

The only index covering that lookup was ``idx_msg_message_tokens_token`` on
``token_index`` alone, so the planner drove the count from the *global* posting
list: for each candidate message it walked every message in the database that
shared a query token and discarded the ones whose id did not match. Search cost
grew as candidates x postings even though a message only owns a handful of
token rows.

The query now probes once per distinct token with ``EXISTS``, which the
``(message_id, position)`` primary key serves directly. These tests build the
real messaging schema in SQLite, run the repository's own constructed SQL, and
pin the plan: the token-index scan must be gone, each token must be one
message-scoped probe, and the rows returned must be identical to the old count
semantics.
"""

import sqlite3

import pytest

from src.core.database.core.schema_splitter import split_sql_statements
from src.core.messaging.repositories.message import MessageRepository
from src.core.messaging.schema import SCHEMA_SQLITE

CONVERSATION_ID = 1
QUERY = "hello world"
QUERY_TOKENS = ("tok:hello", "tok:world")


def _make_db():
    """Fresh in-memory database built from the authoritative messaging schema."""
    conn = sqlite3.connect(":memory:")
    # The schema declares FKs into tables owned by other modules (auth,
    # servers). Foreign-key enforcement is off for this isolated database, so
    # lightweight stand-ins are enough to let the DDL parse.
    conn.execute("CREATE TABLE auth_users (id INTEGER PRIMARY KEY)")
    conn.execute("CREATE TABLE srv_channels (id INTEGER PRIMARY KEY)")
    for statement in split_sql_statements(SCHEMA_SQLITE):
        conn.execute(statement)
    conn.execute(
        "INSERT INTO msg_conversations (id, conversation_type, created_at, updated_at) "
        "VALUES (?, 'dm', 1, 1)",
        (CONVERSATION_ID,),
    )
    return conn


def _seed(conn, count=500):
    """Populate one conversation, every message carrying both query tokens.

    A realistically populated table is required: on a handful of rows a plain
    scan is legitimately cheapest and the plan assertions would be flaky.
    """
    for i in range(1, count + 1):
        conn.execute(
            "INSERT INTO msg_messages "
            "(id, conversation_id, author_id, content, message_type, created_at, updated_at) "
            "VALUES (?, ?, 1, ?, 'text', ?, ?)",
            (i, CONVERSATION_ID, f"hello world {i}", i, i),
        )
        for position, token in enumerate((*QUERY_TOKENS, f"tok:{i}")):
            conn.execute(
                "INSERT INTO msg_message_tokens (message_id, token_index, position) "
                "VALUES (?, ?, ?)",
                (i, token, position),
            )
    conn.execute("ANALYZE")
    conn.commit()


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


def _plan(conn, query, params):
    return "\n".join(
        row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + query, params)
    )


@pytest.fixture
def blind_index(monkeypatch):
    """Deterministic blind indexes: token text maps to ``tok:<word>``."""
    monkeypatch.setattr(
        "src.utils.encryption.blind_index_scope_key", lambda scope: b"k" * 32
    )
    monkeypatch.setattr(
        "src.utils.encryption.blind_index_with_key",
        lambda data, index_key: f"tok:{data}",
    )


@pytest.fixture
def search_db():
    conn = _make_db()
    _seed(conn)
    yield conn
    conn.close()


# The exact pre-fix match clause: one correlated COUNT(DISTINCT) per row.
OLD_COUNT_SQL = """
    SELECT m.* FROM msg_messages m
    WHERE m.conversation_id = ? AND m.deleted = 0 AND (
      m.content LIKE ? ESCAPE '\\' OR (
        SELECT COUNT(DISTINCT t.token_index) FROM msg_message_tokens t
        WHERE t.message_id = m.id AND t.token_index IN (?, ?)
      ) = ?
    )
    ORDER BY m.id DESC
    LIMIT ?
"""


def test_constructed_query_probes_tokens_by_message(search_db, blind_index):
    db = _RecordingDB(search_db)
    MessageRepository(db).search(CONVERSATION_ID, QUERY, limit=50)

    assert db.queries, "repository issued no SQL"
    query, params = db.queries[-1]

    # The count-shaped subquery is gone; one EXISTS per distinct token remains.
    assert "COUNT(DISTINCT" not in query
    assert query.count("EXISTS(SELECT 1 FROM msg_message_tokens") == len(QUERY_TOKENS)

    plan = _plan(search_db, query, params)
    # The global posting-list index must no longer drive the token lookup.
    assert "idx_msg_message_tokens_token" not in plan, f"plan:\n{plan}"
    # Each probe is scoped to the candidate message and reads its token rows.
    assert "message_id=?" in plan, f"plan:\n{plan}"
    assert plan.count("CORRELATED SCALAR SUBQUERY") == len(QUERY_TOKENS), (
        f"plan:\n{plan}"
    )


def test_old_count_shape_scans_the_global_posting_list(search_db):
    """Must-fail-before baseline: the old count query is driven by the token index.

    This is the plan the new construction removes; if it ever stops showing the
    posting-list scan, the seed is no longer representative and the assertion
    above loses its meaning.
    """
    plan = _plan(
        search_db,
        OLD_COUNT_SQL,
        (CONVERSATION_ID, "%hello world%", *QUERY_TOKENS, len(QUERY_TOKENS), 50),
    )
    assert "idx_msg_message_tokens_token" in plan, f"plan:\n{plan}"


def test_duplicate_query_words_probe_once(search_db, blind_index):
    db = _RecordingDB(search_db)
    MessageRepository(db).search(CONVERSATION_ID, "hello hello world", limit=50)

    query, _params = db.queries[-1]
    assert query.count("EXISTS(SELECT 1 FROM msg_message_tokens") == len(QUERY_TOKENS)


def test_results_match_old_count_semantics(blind_index):
    """Same rows as the count form: content substring OR every token present."""
    conn = _make_db()
    try:
        # (id, content, stored tokens)
        rows = [
            (1, "hello world plain", ()),  # content matches
            (2, "encrypted", QUERY_TOKENS),  # all tokens match
            (3, "encrypted", ("tok:hello",)),  # partial tokens
            (4, "something else", ("tok:other",)),  # no match
            (5, "hello there", ("tok:world",)),  # content partial + one token
            (6, "encrypted", ("tok:hello", "tok:world", "tok:extra")),
        ]
        for message_id, content, tokens in rows:
            conn.execute(
                "INSERT INTO msg_messages "
                "(id, conversation_id, author_id, content, message_type, created_at, updated_at) "
                "VALUES (?, ?, 1, ?, 'text', ?, ?)",
                (message_id, CONVERSATION_ID, content, message_id, message_id),
            )
            for position, token in enumerate(tokens):
                conn.execute(
                    "INSERT INTO msg_message_tokens (message_id, token_index, position) "
                    "VALUES (?, ?, ?)",
                    (message_id, token, position),
                )
        conn.commit()

        expected = [
            message_id
            for message_id, content, tokens in sorted(rows, reverse=True)
            if "hello world" in content or set(QUERY_TOKENS) <= set(tokens)
        ]
        assert expected  # non-vacuous

        results = MessageRepository(_RecordingDB(conn)).search(
            CONVERSATION_ID, QUERY, limit=50
        )
        assert [row["id"] for row in results] == expected
    finally:
        conn.close()
