"""PERF: FTS5 summary counts read the docsize shadow table, not the index.

``SELECT COUNT(*) FROM search_messages_fts`` walks the whole full-text index
through the FTS5 virtual-table cursor (163ms for 199k documents on this box).
``%_docsize`` holds exactly one row per live document, so counting it returns
the identical total in ~0.2ms. These tests pin the fast source, prove the
numbers still match the FTS tables after inserts *and* deletes, and keep the
plain-FTS fallback working for tables created without column sizes.
"""

import pytest

from src.core.search.indexer.sqlite_fts import SQLiteFTS5Indexer
from src.core.search.models import IndexedMessage, IndexedServer, IndexedUser

pytestmark = [pytest.mark.search]


class _RecordingDB:
    """DB double that records every statement and can fail the docsize read."""

    def __init__(self, *, docsize_available=True):
        self.docsize_available = docsize_available
        self.statements = []

    def fetch_one(self, query, params=None):
        self.statements.append(str(query))
        if "_docsize" in query:
            if not self.docsize_available:
                raise RuntimeError("no such table: search_messages_fts_docsize")
            return {"message_count": 7, "user_count": 3, "server_count": 2}
        return {"message_count": 70, "user_count": 30, "server_count": 20}


def _make_indexer(db):
    indexer = SQLiteFTS5Indexer(db)
    indexer._initialized = True  # skip bootstrap; only the stats read matters
    return indexer


def test_stats_count_from_docsize_in_one_read():
    db = _RecordingDB()
    stats = _make_indexer(db).get_stats()

    assert len(db.statements) == 1
    assert "_docsize" in db.statements[0]
    assert stats == {
        "backend": "sqlite_fts5",
        "message_count": 7,
        "user_count": 3,
        "server_count": 2,
        "healthy": True,
    }


def test_stats_fall_back_to_fts_tables_without_docsize():
    db = _RecordingDB(docsize_available=False)
    stats = _make_indexer(db).get_stats()

    # One failed docsize probe, then the plain-FTS aggregate.
    assert len(db.statements) == 2
    assert "_docsize" in db.statements[0]
    assert "search_messages_fts" in db.statements[1]
    assert stats["message_count"] == 70
    assert stats["user_count"] == 30
    assert stats["server_count"] == 20
    assert stats["healthy"] is True


def test_stats_match_fts_totals_after_inserts_and_deletes(db):
    """Parity on a real FTS5 index: the docsize total tracks deletes too."""
    indexer = SQLiteFTS5Indexer(db)
    assert indexer.initialize() is True

    for i in range(5):
        indexer.index_message(
            IndexedMessage(
                message_id=1000 + i,
                content=f"countable message {i}",
                author_id=1,
                conversation_id=1,
                created_at=1700000000000 + i,
            )
        )
    indexer.index_user(IndexedUser(user_id=1, username="alice"))
    indexer.index_user(IndexedUser(user_id=2, username="bob"))
    indexer.index_server(IndexedServer(server_id=1, name="one"))

    # Deletes must disappear from both the FTS table and its docsize rows.
    indexer.remove_message(1000)
    indexer.remove_user(1)
    indexer.remove_server(1)

    stats = indexer.get_stats()
    for key, table in (
        ("message_count", "search_messages_fts"),
        ("user_count", "search_users_fts"),
        ("server_count", "search_servers_fts"),
    ):
        expected = db.fetch_one(f"SELECT COUNT(*) AS n FROM {table}")["n"]
        assert stats[key] == expected
    assert stats["healthy"] is True
