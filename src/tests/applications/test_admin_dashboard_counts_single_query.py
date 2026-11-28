"""Regression: admin dashboard user counts resolve in one aggregate query.

``get_admin_dashboard_counts`` feeds the most-polled admin endpoint. Its three
counters all read ``auth_users`` and used to be three sequential COUNT queries
(each with a table-existence probe). Keep them in one conditional-aggregation
pass and pin the returned values so a refactor cannot restore the N+1 shape or
shift a counter onto the wrong predicate.
"""

import pytest


NOW = 1_700_000_000_000
CUTOFF = NOW - 86_400_000


def _clear_users(db):
    db.execute("DELETE FROM auth_users")


def _insert_user(db, uid, last_login, deletion_status):
    db.execute(
        "INSERT INTO auth_users "
        "(id, username, password_hash, permissions, created_at, updated_at, "
        " last_login_at, deletion_status) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (uid, "dashuser%d" % uid, "h", "[]", 0, 0, last_login, deletion_status),
    )


@pytest.mark.applications
class TestAdminDashboardCountsSingleQuery:
    def test_counts_values(self, db, app_manager, monkeypatch):
        monkeypatch.setattr(app_manager, "_get_timestamp", lambda: NOW)
        _clear_users(db)

        _insert_user(db, 1, NOW, "active")                 # recent + active
        _insert_user(db, 2, NOW, "frozen")                 # recent + frozen
        _insert_user(db, 3, CUTOFF - 1, "active")          # stale + active
        _insert_user(db, 4, CUTOFF - 1, "frozen")          # stale + frozen
        _insert_user(db, 5, None, "active")                # never logged in

        counts = app_manager.get_admin_dashboard_counts()
        assert counts["total_users"] == 5
        assert counts["active_users"] == 2
        assert counts["scheduled_deletions"] == 2
        assert counts["db_status"] == "healthy"

    def test_counts_zero_on_empty_table(self, db, app_manager, monkeypatch):
        monkeypatch.setattr(app_manager, "_get_timestamp", lambda: NOW)
        _clear_users(db)
        counts = app_manager.get_admin_dashboard_counts()
        assert counts["total_users"] == 0
        assert counts["active_users"] == 0
        assert counts["scheduled_deletions"] == 0
        assert counts["db_status"] == "healthy"

    def test_counts_use_one_aggregate_query(self, db, app_manager, monkeypatch):
        monkeypatch.setattr(app_manager, "_get_timestamp", lambda: NOW)
        _clear_users(db)
        _insert_user(db, 1, NOW, "frozen")

        calls = []
        original_one = db.fetch_one

        def counted_one(query, params=()):
            calls.append(query)
            return original_one(query, params)

        db.fetch_one = counted_one
        try:
            counts = app_manager.get_admin_dashboard_counts()
        finally:
            db.fetch_one = original_one

        count_queries = [q for q in calls if "count(" in q.lower()]
        assert len(count_queries) == 1, count_queries
        batched = count_queries[0]
        assert "SUM(CASE WHEN last_login_at > ?" in batched, batched
        assert "SUM(CASE WHEN deletion_status = 'frozen'" in batched, batched
        assert counts["total_users"] == 1
        assert counts["active_users"] == 1
        assert counts["scheduled_deletions"] == 1
