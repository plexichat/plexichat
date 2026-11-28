"""Focused budget/value regression for the admin bot-stats summary.

The system-wide counters must be read in a single aggregate query rather than
one sequential COUNT per counter, with the returned values and the set of
scoped source tables unchanged.
"""

from src.core.applications.manager.admin import _BOT_STAT_COLUMNS


class _RecordingDB:
    def __init__(self, row, present=None):
        self.row = row
        self.present = present
        self.fetch_one_calls = []
        self.table_exists_calls = []

    def table_exists(self, table):
        self.table_exists_calls.append(table)
        return True if self.present is None else table in self.present

    def fetch_one(self, sql, params=()):
        self.fetch_one_calls.append((" ".join(sql.split()), tuple(params)))
        return dict(self.row)


def _stats(app_manager, monkeypatch, row, present=None):
    db = _RecordingDB(row, present)
    monkeypatch.setattr(app_manager, "_db", db)
    return app_manager.get_admin_bot_stats(), db


def test_admin_bot_stats_uses_one_aggregate_query(app_manager, monkeypatch):
    row = {
        "total_applications": 11,
        "total_bots": 7,
        "total_approved": 5,
        "total_pending_requests": 4,
        "total_installations": 9,
        "servers_with_bots": 3,
        "recent_approvals": 2,
        "recent_requests": 6,
    }
    stats, db = _stats(app_manager, monkeypatch, row)

    assert len(db.fetch_one_calls) == 1, db.fetch_one_calls
    sql, params = db.fetch_one_calls[0]
    for column in _BOT_STAT_COLUMNS:
        assert f"AS {column}" in sql, column
    assert sql.count("LEFT JOIN (SELECT") == 4  # four source tables, one query
    assert stats == row
    # Both recent windows share the same 7-day cutoff.
    assert len(params) == 2 and params[0] == params[1]


def test_admin_bot_stats_scope_tables_unchanged(app_manager, monkeypatch):
    _, db = _stats(app_manager, monkeypatch, {})
    assert set(db.table_exists_calls) == {
        "app_applications",
        "app_approved_bots",
        "app_bot_requests",
        "app_installations",
    }


def test_admin_bot_stats_missing_tables_are_zero(app_manager, monkeypatch):
    stats, db = _stats(app_manager, monkeypatch, {}, present=set())
    assert len(db.fetch_one_calls) == 1
    assert stats == {column: 0 for column in _BOT_STAT_COLUMNS}
