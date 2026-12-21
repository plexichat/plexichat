"""Regression guards for two search hot-path inefficiencies.

1. ``PostgresIndexer`` used to probe ``websearch_to_tsquery`` support once per
   search (six entry points), a needless DB round-trip on every request. The
   tri-state answer is now cached for the connection.
2. ``search_messages_page`` re-ran the same bulk channel/conversation ACL
   queries for every backend page. A *request-scoped* memo resolves each id
   once per search, keyed to the user so a decision can never cross users or
   outlive the permission snapshot.

These tests pin result parity, the no-cross-user-leak invariant, and that work
stays bounded as hits/pages grow. They use lightweight fakes so they run as
fast unit tests without the full application bootstrap.
"""

import importlib.util
import sqlite3
from pathlib import Path

import pytest

from src.core.search.indexer.postgres import PostgresIndexer, _escape_like
from src.core.search.manager.access import AccessControlMixin
from src.core.search.models import MessageSearchResult

pytestmark = [pytest.mark.unit, pytest.mark.search]


# --- websearch capability probe -------------------------------------------


class _CountingFakeDB:
    def __init__(self):
        self.probe_calls = 0
        self.selects = []

    def execute(self, query, params=None):
        return None

    def fetch_one(self, query, params=None):
        if "SELECT 1" in query and "websearch_to_tsquery" in query:
            self.probe_calls += 1
        return {"?": 1}

    def fetch_all(self, query, params=None):
        self.selects.append((query, params))
        return []


def test_websearch_support_probe_runs_once_per_indexer():
    db = _CountingFakeDB()
    indexer = PostgresIndexer(db)

    for _ in range(25):
        # Every search entry point consults the capability.
        indexer.search_messages("needle")
        indexer.search_users("needle")
        indexer.search_servers("needle")

    assert db.probe_calls == 1


def test_websearch_probe_cache_result_parity_and_reset():
    # Cached value must be identical to the un-cached one for both branches,
    # and close() must invalidate so a re-opened indexer re-probes.
    supported = _CountingFakeDB()
    idx = PostgresIndexer(supported)
    assert idx._check_websearch_support() is True
    assert idx._check_websearch_support() is True
    assert supported.probe_calls == 1
    idx.close()
    assert idx._check_websearch_support() is True
    assert supported.probe_calls == 2

    class _Unsupported(_CountingFakeDB):
        def fetch_one(self, query, params=None):
            if "websearch_to_tsquery" in query:
                self.probe_calls += 1
                raise RuntimeError("unsupported function")
            return None

    unsupported = _Unsupported()
    idx2 = PostgresIndexer(unsupported)
    assert idx2._check_websearch_support() is False
    assert idx2._check_websearch_support() is False
    assert unsupported.probe_calls == 1

    # Result parity: with the probe cached, query construction is unchanged —
    # the websearch branch is still selected and LIKE is still escaped.
    db3 = _CountingFakeDB()
    idx3 = PostgresIndexer(db3)
    idx3.initialize()
    idx3.search_messages("%")  # first call primes the probe cache
    idx3.search_messages("%")  # second call reuses it
    sql, params = db3.selects[-1]
    assert "websearch_to_tsquery" in sql
    assert params[1] == f"%{_escape_like('%')}%"


# --- paged ACL memo -------------------------------------------------------

_USER_CHANNELS = {
    1: {42},  # user 1 may read channel 42 only
    2: {43},  # user 2 may read channel 43 only
}
_USER_CONVERSATIONS = {
    1: {7},  # user 1 may read conversation 7 only
    2: {8},  # user 2 may read conversation 8 only
}


class _ACLManager:
    """Fake manager with a simple, per-user ACL and bulk-call counters."""

    def __init__(self):
        self.channel_calls = 0
        self.conversation_calls = 0

    def _can_access_channels_bulk(self, user_id, channel_ids):
        self.channel_calls += 1
        allowed = _USER_CHANNELS.get(user_id, set())
        return {cid: cid in allowed for cid in channel_ids}

    def _can_access_conversations_bulk(self, user_id, conversation_ids):
        self.conversation_calls += 1
        allowed = _USER_CONVERSATIONS.get(user_id, set())
        return {cid: cid in allowed for cid in conversation_ids}

    _verify_results_visible = AccessControlMixin._verify_results_visible
    _backing_channels_for_conversations = (
        AccessControlMixin._backing_channels_for_conversations
    )
    _as_id = staticmethod(AccessControlMixin._as_id)

    class _NoBackingChannelsDB:
        def fetch_all(self, sql, params=None):
            # No srv_channels rows: every conversation is a plain DM here.
            return []

    _db = _NoBackingChannelsDB()


def _hit(message_id, channel_id=None, conversation_id=None):
    return MessageSearchResult(
        id=message_id,
        message_id=message_id,
        content="needle",
        channel_id=channel_id,
        conversation_id=conversation_id,
    )


def test_acl_memo_result_parity():
    """Memoized verification returns exactly the same subset as un-memoized."""
    hits = [
        _hit(1, channel_id=42),  # user 1: allowed
        _hit(2, channel_id=43),  # user 1: denied
        _hit(3, conversation_id=7),  # user 1: allowed
        _hit(4, conversation_id=8),  # user 1: denied
        _hit(5, channel_id=999),  # nonexistent -> denied
        _hit(6),  # neither id -> dropped (fail closed)
    ]
    mgr = _ACLManager()
    baseline = [r.id for r in mgr._verify_results_visible(1, hits)]
    memoized = [r.id for r in mgr._verify_results_visible(1, hits, {})]
    assert memoized == baseline == [1, 3]


def test_acl_memo_does_not_leak_across_users():
    """A memo primed for user 1 must not grant user 2 user 1's decisions."""
    hits = [_hit(1, channel_id=42), _hit(2, channel_id=43)]
    mgr = _ACLManager()
    shared_memo = {}

    assert [r.id for r in mgr._verify_results_visible(1, hits, shared_memo)] == [1]
    # Reusing the same memo for user 2 must re-resolve under user 2's ACL.
    assert [r.id for r in mgr._verify_results_visible(2, hits, shared_memo)] == [2]


def test_acl_memo_work_is_bounded_across_pages():
    """Repeated ids across pages are resolved once; cost is hit-count flat."""
    mgr = _ACLManager()

    # Simulate eight backend pages all hitting the same recurring ids.
    memo = {}
    calls_before = mgr.channel_calls + mgr.conversation_calls
    for page in range(8):
        hits = [_hit(page * 100 + i, channel_id=42) for i in range(25)]
        kept = mgr._verify_results_visible(1, hits, memo)
        assert len(kept) == 25
    added = (mgr.channel_calls + mgr.conversation_calls) - calls_before
    # One channel bulk call for the whole request, not eight.
    assert added == 1

    # Doubling the hits in a single page must not double the bulk queries.
    fresh = _ACLManager()
    fresh._verify_results_visible(1, [_hit(i, channel_id=42) for i in range(10)], {})
    small = fresh.channel_calls
    fresh._verify_results_visible(1, [_hit(i, channel_id=42) for i in range(120)], {})
    assert fresh.channel_calls - small == 1


def test_acl_memo_still_fails_closed():
    """Unreadable / malformed / id-less rows are never returned, cached or not."""
    hits = [
        _hit(1, channel_id=999999999),
        _hit(2, conversation_id=999999999),
        _hit(3),
        _hit(4, channel_id="not-an-int"),
        _hit(5, channel_id=42),
    ]
    mgr = _ACLManager()
    assert [r.id for r in mgr._verify_results_visible(1, hits, {})] == [5]


# --- discovery listing query plan -----------------------------------------
#
# DiscoveryManager.list_public_servers browses one category ordered by
# popularity. The table carried single-column indexes on ``category`` and
# ``member_count DESC``, so the planner could seek the category rows but had
# to temp-sort them on every category tab. Migration 038 adds the composite
# ``(category, member_count)`` index; these tests pin its plan and parity.

_LISTINGS_INDEX_NAME = "idx_search_listings_category_members"

_LISTINGS_TABLE_DDL = (
    "CREATE TABLE search_server_listings ("
    "id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL UNIQUE, "
    "category TEXT NOT NULL, description TEXT, tags TEXT, "
    "member_count INTEGER NOT NULL DEFAULT 0, "
    "online_count INTEGER NOT NULL DEFAULT 0, "
    "verification_level TEXT NOT NULL DEFAULT 'none', "
    "is_verified INTEGER NOT NULL DEFAULT 0, "
    "is_partnered INTEGER NOT NULL DEFAULT 0, "
    "listed_at INTEGER NOT NULL, bumped_at INTEGER NOT NULL, "
    "bump_count INTEGER NOT NULL DEFAULT 0, listed_by INTEGER NOT NULL)"
)

# The "before" state: the listing indexes the search schema defines apart
# from the new composite one.
_LISTINGS_BASELINE_INDEX_DDL = (
    "CREATE INDEX idx_search_listings_category ON search_server_listings(category)",
    "CREATE INDEX idx_search_listings_bumped ON search_server_listings(bumped_at DESC)",
    "CREATE INDEX idx_search_listings_members ON search_server_listings(member_count DESC)",
)

# DiscoveryManager.list_public_servers: optional category filter, default
# member_count sort, offset page.
_DISCOVERY_SELECT = (
    "SELECT l.*, s.name as server_name, s.icon_url as server_icon "
    "FROM search_server_listings l "
    "LEFT JOIN srv_servers s ON l.server_id = s.id "
)
_DISCOVERY_QUERY = (
    _DISCOVERY_SELECT
    + "WHERE l.category = ? ORDER BY member_count DESC LIMIT ? OFFSET ?"
)
_DISCOVERY_PARAMS = ("gaming", 25, 0)
_MEMBER_SORT_QUERY = _DISCOVERY_SELECT + "ORDER BY member_count DESC LIMIT ? OFFSET ?"


def _load_discovery_index_migration():
    import src.core.migrations.migrations as pkg

    path = Path(pkg.__file__).parent / "038_search_listings_category_members_index.py"
    spec = importlib.util.spec_from_file_location(
        "migration_038_search_listings_category_members_index", path
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _ListingsDb:
    """Minimal db facade: the migration only calls ``execute``."""

    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, params=None):
        return self.conn.execute(sql)


def _make_listings_db(with_index):
    conn = sqlite3.connect(":memory:")
    conn.execute(_LISTINGS_TABLE_DDL)
    conn.execute(
        "CREATE TABLE srv_servers (id INTEGER PRIMARY KEY, name TEXT, icon_url TEXT)"
    )
    for ddl in _LISTINGS_BASELINE_INDEX_DDL:
        conn.execute(ddl)
    if with_index:
        _load_discovery_index_migration().up(_ListingsDb(conn))
    return conn


@pytest.fixture
def listings_db():
    conn = _make_listings_db(with_index=True)
    yield conn
    conn.close()


def _plan(conn, query, params):
    return "\n".join(
        row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + query, params)
    )


def _seed_listings(conn):
    """Populate categories and member counts so the planner keeps the index.

    A realistically populated table is needed: on a handful of rows a full
    scan plus sort is legitimately cheaper and the plan assertions would be
    flaky.
    """
    categories = ("gaming", "music", "social", "other")
    conn.executemany(
        "INSERT INTO search_server_listings "
        "(id, server_id, category, member_count, bumped_at, listed_at, listed_by) "
        "VALUES (?, ?, ?, ?, ?, ?, 0)",
        # Unique member counts keep the popularity order deterministic, so the
        # parity check compares an actual order and not tie-breaking noise.
        [(i, i + 1, categories[i % 4], i, i * 7, i) for i in range(1, 2001)],
    )
    conn.execute("ANALYZE")
    conn.commit()


class TestDiscoveryListingIndexPlan:
    def test_index_definitions_are_static_identifiers(self):
        from src.core.security.hardening import require_identifier

        migration = _load_discovery_index_migration()
        covered = {(name, table, cols) for name, table, cols in migration.INDEXES}
        assert len(covered) == len(migration.INDEXES)
        for name, table, columns in migration.INDEXES:
            require_identifier(name, "index name")
            require_identifier(table, "table name")
            assert columns, f"{name} must define at least one column"
            for col in columns:
                require_identifier(col, "column name")

    def test_migration_matches_schema_definition(self):
        # The migration that retrofits existing databases must not drift from
        # the authoritative schema definition used for fresh installs.
        from src.core.search.schema import SCHEMA

        migration = _load_discovery_index_migration()
        for name, table, columns in migration.INDEXES:
            definition = f"{table}({', '.join(columns)})"
            assert (
                f"CREATE INDEX IF NOT EXISTS {name}\n    ON {definition}" in SCHEMA
                or f"CREATE INDEX IF NOT EXISTS {name} ON {definition}" in SCHEMA
            )

    def test_up_is_idempotent(self, listings_db):
        _load_discovery_index_migration().up(_ListingsDb(listings_db))

    def test_plan_uses_composite_index(self, listings_db):
        _seed_listings(listings_db)
        plan = _plan(listings_db, _DISCOVERY_QUERY, _DISCOVERY_PARAMS)
        assert _LISTINGS_INDEX_NAME in plan, f"plan:\n{plan}"
        assert "SCAN search_server_listings" not in plan, f"plan:\n{plan}"
        assert "USE TEMP B-TREE FOR ORDER BY" not in plan, (
            f"category discovery regressed to a temporary sort:\n{plan}"
        )

    def test_baseline_sorts_without_composite_index(self):
        # Must-fail-before: without migration 038 the category index finds the
        # rows and the planner temp-sorts them.
        conn = _make_listings_db(with_index=False)
        try:
            _seed_listings(conn)
            plan = _plan(conn, _DISCOVERY_QUERY, _DISCOVERY_PARAMS)
            assert "USE TEMP B-TREE FOR ORDER BY" in plan, f"plan:\n{plan}"
            assert _LISTINGS_INDEX_NAME not in plan
        finally:
            conn.close()

    def test_unfiltered_member_sort_keeps_its_index(self, listings_db):
        _seed_listings(listings_db)
        plan = _plan(listings_db, _MEMBER_SORT_QUERY, (25, 0))
        assert "idx_search_listings_members" in plan, f"plan:\n{plan}"
        assert _LISTINGS_INDEX_NAME not in plan, (
            f"new index stole the unfiltered member sort:\n{plan}"
        )

    def test_results_parity(self):
        # Adding an index must not change which rows come back or their order.
        baseline = _make_listings_db(with_index=False)
        indexed = _make_listings_db(with_index=True)
        try:
            _seed_listings(baseline)
            _seed_listings(indexed)
            before = [
                tuple(r) for r in baseline.execute(_DISCOVERY_QUERY, _DISCOVERY_PARAMS)
            ]
            after = [
                tuple(r) for r in indexed.execute(_DISCOVERY_QUERY, _DISCOVERY_PARAMS)
            ]
            assert before == after
            assert before, "parity check needs at least one row to be meaningful"
        finally:
            baseline.close()
            indexed.close()
