"""Regression: admin dashboard user counts use one batched COUNT query.

``get_admin_dashboard_counts`` used to scan the large ``auth_users`` table three
times (total users, recently active, scheduled deletions) on every cold
dashboard build. Its sibling feature-stats helper was already folded into a
single batched query; this pins the same single-scan shape for the user counts
so a refactor cannot silently restore the N+1 on this admin hot path.
"""

import pytest


EXPECTED_KEYS = {
    "total_users",
    "active_users",
    "scheduled_deletions",
    "db_status",
}


@pytest.mark.applications
class TestAdminDashboardCountsSingleScan:
    def test_user_counts_are_one_conditional_aggregate(self, db, app_manager):
        calls = []
        original_one = db.fetch_one

        def counted_one(query, params=None):
            calls.append(query)
            return original_one(query, params)

        db.fetch_one = counted_one
        try:
            stats = app_manager.get_admin_dashboard_counts()
        finally:
            db.fetch_one = original_one

        user_scans = [q for q in calls if "auth_users" in q.lower()]
        assert len(user_scans) == 1, (
            f"auth_users scanned {len(user_scans)} times: {user_scans}"
        )
        assert "count(" in user_scans[0].lower()
        assert user_scans[0].lower().count("sum(case when") == 2
        assert set(stats) == EXPECTED_KEYS

    def test_folded_counts_match_independent_sql(self, db, app_manager):
        # Seed rows with distinct activity/deletion states so each conditional
        # arm contributes a non-zero value and a swapped column would be seen.
        now_ms = int(app_manager._get_timestamp())
        for uid, name, login, status in (
            (900001, "dash-active", now_ms, "active"),
            (900002, "dash-frozen", now_ms - 10 * 86400000, "frozen"),
            (900003, "dash-idle", now_ms - 10 * 86400000, "active"),
        ):
            db.execute(
                "INSERT INTO auth_users "
                "(id, username, password_hash, permissions, created_at, updated_at, "
                "last_login_at, deletion_status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (uid, name, "hash", "[]", now_ms, now_ms, login, status),
            )

        stats = app_manager.get_admin_dashboard_counts()
        total = db.fetch_one("SELECT COUNT(*) AS c FROM auth_users")["c"]
        cutoff = int(app_manager._get_timestamp() - 86400000)
        active = db.fetch_one(
            "SELECT COUNT(*) AS c FROM auth_users WHERE last_login_at > ?", (cutoff,)
        )["c"]
        frozen = db.fetch_one(
            "SELECT COUNT(*) AS c FROM auth_users WHERE deletion_status = 'frozen'"
        )["c"]
        assert stats["total_users"] == total
        assert stats["active_users"] == active
        assert stats["scheduled_deletions"] == frozen
