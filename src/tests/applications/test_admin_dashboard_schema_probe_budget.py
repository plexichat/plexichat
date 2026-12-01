"""Regression: dashboard aggregation batches schema probes into one read.

The cold dashboard summary (TTL two seconds, polled continuously) used to
probe table existence once per counter: ten names for feature stats and four
for bot stats. Every probe is a metadata round trip, so the summary paid
fourteen DB calls just to learn which tables were present before it issued
its aggregate queries. The real Database now resolves the whole name set in
one ``IN`` query; these tests pin that bounded shape and keep the legacy
per-table fallback for duck-typed doubles.
"""

from src.core.applications.manager.admin import (
    AdminMixin,
    _BOT_STAT_COLUMNS,
    _FEATURE_COUNT_COLUMNS,
)


class _BulkProbeDB:
    """DB double that exposes the batched existence API and records reads."""

    def __init__(self, existing):
        self.existing = set(existing)
        self.probe_calls = []
        self.legacy_probes = []
        self.fetch_calls = []

    def existing_tables(self, names):
        self.probe_calls.append(tuple(names))
        return {name for name in names if name in self.existing}

    def table_exists(self, name):
        self.legacy_probes.append(name)
        return name in self.existing

    def fetch_one(self, query, params=None):
        self.fetch_calls.append(("one", " ".join(query.split())))
        return {column: 1 for column in _BOT_STAT_COLUMNS}

    def fetch_all(self, query, params=None):
        self.fetch_calls.append(("all", " ".join(query.split())))
        return [{"category": "spam", "count": 3}]


class _LegacyProbeDB(_BulkProbeDB):
    """A double with only the old per-table probe, for the fallback contract."""

    existing_tables = None  # attribute present but not callable


class _Stats(AdminMixin):
    def __init__(self, db):
        self._db = db

    def _get_timestamp(self):
        return 1_700_000_000_000


def test_feature_stats_resolve_all_schema_names_in_one_probe():
    db = _BulkProbeDB(
        {
            "user_bookmarks",
            "msg_messages",
            "user_profiles",
            "push_tokens",
            "webhook_retry_queue",
            "message_reports",
            "dm_spam_filters",
            "thread_threads",
            "msg_scheduled",
            "msg_forwarded",
        }
    )
    stats = _Stats(db).get_admin_dashboard_feature_stats()

    assert len(db.probe_calls) == 1, db.probe_calls
    assert db.legacy_probes == [], db.legacy_probes
    probed = set(db.probe_calls[0])
    assert {
        "user_bookmarks",
        "msg_messages",
        "user_profiles",
        "push_tokens",
        "webhook_retry_queue",
        "message_reports",
        "dm_spam_filters",
        "thread_threads",
    } <= probed
    assert {
        "msg_scheduled",
        "scheduled_messages",
        "msg_forwarded",
        "forwarded_messages",
    } <= probed
    # One batched aggregate + one bounded grouped report read.
    assert len(db.fetch_calls) == 2, db.fetch_calls
    assert set(_FEATURE_COUNT_COLUMNS) <= set(stats)


def test_bot_stats_resolve_all_schema_names_in_one_probe():
    db = _BulkProbeDB(
        {
            "app_applications",
            "app_approved_bots",
            "app_bot_requests",
            "app_installations",
        }
    )
    stats = _Stats(db).get_admin_bot_stats()

    assert len(db.probe_calls) == 1, db.probe_calls
    assert db.legacy_probes == [], db.legacy_probes
    assert set(db.probe_calls[0]) == {
        "app_applications",
        "app_approved_bots",
        "app_bot_requests",
        "app_installations",
    }
    assert stats == {column: 1 for column in _BOT_STAT_COLUMNS}


def test_legacy_table_exists_probe_is_still_supported():
    db = _LegacyProbeDB({"app_applications"})
    stats = _Stats(db).get_admin_bot_stats()

    assert db.probe_calls == []
    assert set(db.legacy_probes) == {
        "app_applications",
        "app_approved_bots",
        "app_bot_requests",
        "app_installations",
    }
    assert set(stats) == set(_BOT_STAT_COLUMNS)


def test_database_existing_tables_uses_one_round_trip(db):
    """The concrete Database resolves a mixed name set in a single query."""
    calls = []
    original = db.fetch_all

    def counted(query, params=None):
        calls.append(" ".join(query.split()))
        return original(query, params)

    db.fetch_all = counted
    try:
        found = db.existing_tables(["auth_users", "no_such_table_l19b"])
    finally:
        db.fetch_all = original

    assert found == {"auth_users"}, found
    assert len(calls) == 1, calls
    assert " IN (?, ?)" in calls[0], calls[0]
