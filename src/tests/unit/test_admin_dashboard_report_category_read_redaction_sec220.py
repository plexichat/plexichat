"""SEC-220: admin dashboard metrics redact stored report categories on read.

``GET /admin/dashboard`` (``metrics.read``) emits ``message_reports.category``
as a chart label. The sibling moderator report reads normalise and redact that
same stored column; the dashboard only stripped control characters, so a
credential in a legacy row survived verbatim in the metrics response. Both
serialization branches -- the core feature-stats producer and the route that
builds the response -- must scrub it at read time.
"""

from __future__ import annotations

import inspect
from unittest.mock import patch

import src.api.routes.admin.dashboard as dashboard
from src.core.applications.manager.admin import AdminMixin

SECRET = "s3cr3t-do-not-leak-sec220"
# ``key=value`` is the shape redact_secrets recognises, so this is a genuinely
# leaky canary rather than a random string that would never have matched.
CANARY = f"spam password={SECRET}"


class _FakeStatsDB:
    def __init__(self, report_rows):
        self._report_rows = report_rows

    def table_exists(self, table):
        return True

    def fetch_one(self, query, params=None):
        return {}

    def fetch_all(self, query, params=None):
        return self._report_rows


def _manager(report_rows):
    mgr = object.__new__(AdminMixin)
    mgr._db = _FakeStatsDB(report_rows)
    return mgr


def _features():
    return {
        "bookmarks": 3,
        "report_categories": [
            {"category": CANARY, "count": 2},
            {"category": "spam", "count": 1},
        ],
    }


def test_dashboard_route_redacts_canary_in_report_category():
    assert SECRET in CANARY  # fixture really carries the secret (non-vacuity)
    called = {"n": 0}

    def _producer():
        called["n"] += 1
        return _features()

    with (
        patch("src.core.admin.get_ticket_counts", return_value={}),
        patch("src.core.telemetry.is_setup", return_value=False),
        patch.object(
            dashboard.applications,
            "get_admin_dashboard_counts",
            return_value={
                "total_users": 1,
                "active_users": 1,
                "scheduled_deletions": 0,
                "db_status": "healthy",
            },
        ),
        patch.object(
            dashboard.applications,
            "get_admin_dashboard_feature_stats",
            side_effect=_producer,
        ),
    ):
        response = dashboard._build_dashboard_response()

    categories = response.feature_stats["report_categories"]
    assert called["n"] == 1  # the canary row really reached the response
    assert len(categories) == 2  # no branch silently dropped it
    assert SECRET not in repr(categories), repr(categories)
    assert "[REDACTED]" in categories[0]["category"]
    assert "spam" in categories[0]["category"]  # reviewer context survives
    assert categories[1]["category"] == "spam"  # ordinary label untouched
    assert categories[0]["count"] == 2


def test_feature_stats_producer_redacts_canary():
    assert SECRET in CANARY
    stats = _manager(
        [{"category": CANARY, "count": 4}]
    ).get_admin_dashboard_feature_stats()
    items = stats["report_categories"]
    assert len(items) == 1
    assert SECRET not in repr(items), repr(items)
    assert "[REDACTED]" in items[0]["category"]
    assert "spam" in items[0]["category"]
    assert items[0]["count"] == 4
    assert stats["bookmarks"] == 0


def test_both_serialization_branches_keep_the_read_time_guard():
    route_src = inspect.getsource(dashboard._build_dashboard_response)
    assert "redact_secrets" in route_src
    assert "report_categories" in route_src
    core_src = inspect.getsource(AdminMixin.get_admin_dashboard_feature_stats)
    assert "redact_secrets" in core_src
    assert "report_categories" in core_src
