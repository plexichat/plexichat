"""PERF-23: index summary stats use one aggregate read, not three COUNTs."""

import pytest

from src.core.search.indexer.sqlite_fts import SQLiteFTS5Indexer
from src.core.search.indexer.postgres import PostgresIndexer


class _CountingDB:
    """Answer a folded aggregate and record every statement issued."""

    def __init__(self, **counts):
        self.counts = counts
        self.statements = []

    def fetch_one(self, query, params=None):
        self.statements.append(str(query))
        return dict(self.counts)


def _make(indexer_cls):
    db = _CountingDB(message_count=7, user_count=3, server_count=2)
    indexer = indexer_cls(db)
    indexer._initialized = True  # skip bootstrap; get_stats must do one read
    return db, indexer


@pytest.mark.parametrize(
    "indexer_cls,backend",
    [(SQLiteFTS5Indexer, "sqlite_fts5"), (PostgresIndexer, "postgres")],
    ids=["sqlite", "postgres"],
)
def test_summary_stats_are_one_aggregate_read_with_same_values(indexer_cls, backend):
    db, indexer = _make(indexer_cls)

    stats = indexer.get_stats()

    # Exactly one backend round trip, whatever the index size.
    assert len(db.statements) == 1
    sql = db.statements[0].upper()
    assert sql.count("COUNT(") == 3  # all three totals folded into one SELECT
    assert stats == {
        "backend": backend,
        "message_count": 7,
        "user_count": 3,
        "server_count": 2,
        "healthy": True,
    }


def test_summary_stats_still_report_zeroes_when_no_row_is_returned():
    db, indexer = _make(SQLiteFTS5Indexer)
    db.fetch_one = lambda query, params=None: (db.statements.append(str(query)), None)[
        1
    ]

    stats = indexer.get_stats()

    assert len(db.statements) == 1
    assert stats["message_count"] == 0
    assert stats["user_count"] == 0
    assert stats["server_count"] == 0
    assert stats["healthy"] is True
