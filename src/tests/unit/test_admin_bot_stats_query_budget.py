"""Admin bot stats (a status endpoint) must use a bounded number of queries.

The eight counters used to cost one COUNT plus one table-existence probe each.
They are now folded into one batched SELECT; this test pins the query count so
a future counter added as another standalone COUNT fails immediately.
"""

from src.core.applications.manager.admin import AdminMixin

COUNTERS = (
    "total_applications",
    "total_bots",
    "total_approved",
    "total_pending_requests",
    "total_installations",
    "servers_with_bots",
    "recent_approvals",
    "recent_requests",
)


class _CountingDB:
    """Count every fetch so table probes cannot hide extra round trips."""

    def __init__(self, present=True):
        self.present = present
        self.fetch_calls = []

    def table_exists(self, table):
        return self.present

    def fetch_one(self, sql, params=()):
        self.fetch_calls.append((sql, tuple(params)))
        return {c: 3 for c in COUNTERS} if self.present else {}


class _Stats(AdminMixin):
    def __init__(self, db):
        self._db = db

    def _get_timestamp(self):
        return 1_700_000_000_000


def test_bot_stats_counters_are_fetched_in_one_bounded_query():
    db = _CountingDB()
    stats = _Stats(db).get_admin_bot_stats()

    # Four bounded table probes + exactly one batched COUNT query, independent
    # of how many counters the endpoint reports.
    assert len(db.fetch_calls) <= 5
    count_queries = [sql for sql, _ in db.fetch_calls if "COUNT(" in sql]
    assert len(count_queries) == 1
    assert all(f"AS {c}" in count_queries[0] for c in COUNTERS), count_queries[0]
    assert stats == {c: 3 for c in COUNTERS}


def test_bot_stats_missing_tables_yield_zero_counters():
    db = _CountingDB(present=False)
    stats = _Stats(db).get_admin_bot_stats()
    assert len(db.fetch_calls) == 1
    assert stats == {c: 0 for c in COUNTERS}
