"""Query-plan guards for the membership-driven server list.

``get_servers`` (the ``GET /users/@me/servers`` page) and the uncached
``get_server_ids`` projection (the audit-log server fan-out) read one caller's
servers ordered by name. They used a correlated ``EXISTS`` over
``srv_servers``: there is no index on ``srv_servers(name)``, so the planner
scanned *every* non-deleted server, probed membership for each row, and only
then sorted and applied the ``LIMIT``. The work therefore grew with the total
server count, not with the caller's memberships.

The statements now resolve the caller's memberships once with an
uncorrelated ``IN`` subquery over ``idx_srv_members_user`` and seek each hit by
``srv_servers`` primary key. These tests build the real server tables in
SQLite, run the exact module-level SQL the manager executes, and pin the plan:
the ``srv_servers`` scan must be gone, memberships must drive the page, and
the rows returned must be identical to the ``EXISTS`` form.
"""

import sqlite3

import pytest

from src.core.servers.manager.server_ops import (
    _USER_SERVER_IDS_QUERY,
    _USER_SERVERS_QUERY,
)

# The previous shape, kept here as the must-fail-before baseline.
OLD_SERVERS_QUERY = """
    SELECT s.*
    FROM srv_servers s
    WHERE s.deleted = 0
      AND EXISTS (
          SELECT 1 FROM srv_members
          WHERE server_id = s.id AND user_id = ?
      )
    ORDER BY s.name
    LIMIT ?
"""

TABLE_DDL = (
    "CREATE TABLE srv_servers (id INTEGER PRIMARY KEY, name TEXT NOT NULL, "
    "owner_id INTEGER NOT NULL, created_at INTEGER NOT NULL, "
    "updated_at INTEGER NOT NULL, deleted INTEGER DEFAULT 0)",
    "CREATE TABLE srv_members (id INTEGER PRIMARY KEY, server_id INTEGER NOT NULL, "
    "user_id INTEGER NOT NULL, joined_at INTEGER NOT NULL, "
    "updated_at INTEGER NOT NULL, UNIQUE(server_id, user_id))",
)
BASELINE_INDEX_DDL = (
    "CREATE INDEX idx_srv_servers_owner ON srv_servers(owner_id)",
    "CREATE INDEX idx_srv_servers_deleted ON srv_servers(deleted)",
    "CREATE INDEX idx_srv_members_server ON srv_members(server_id)",
    "CREATE INDEX idx_srv_members_user ON srv_members(user_id)",
)


def _make_db():
    conn = sqlite3.connect(":memory:")
    for ddl in TABLE_DDL + BASELINE_INDEX_DDL:
        conn.execute(ddl)
    return conn


def _seed(conn, servers=3000):
    """Large server catalogue, sparse memberships, one deleted server.

    A realistically populated catalogue is required: on a handful of rows a
    full scan is legitimately cheapest and the plan assertions would be
    flaky. The deleted server proves the visibility gate still applies.
    """
    conn.executemany(
        "INSERT INTO srv_servers (id, name, owner_id, created_at, updated_at, deleted) "
        "VALUES (?, ?, 1, 1, 1, ?)",
        [
            (i, f"server-{(i * 7919) % 1_000_003:06d}", 1 if i == 2500 else 0)
            for i in range(1, servers + 1)
        ],
    )
    member_rows = []
    member_id = 1
    # user 1 belongs to 20 servers (plus the soft-deleted server 2500), user 2
    # to 200; the rest are other people.
    for user_id, owned in (
        (1, list(range(10, servers, 150)) + [2500]),
        (2, list(range(5, servers, 15))),
    ):
        for server_id in owned:
            member_rows.append((member_id, server_id, user_id, 1, 1))
            member_id += 1
    for i in range(20_000):
        member_rows.append((member_id, (i % servers) + 1, 100 + (i // servers), 1, 1))
        member_id += 1
    conn.executemany(
        "INSERT INTO srv_members (id, server_id, user_id, joined_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?)",
        member_rows,
    )
    conn.execute("ANALYZE")
    conn.commit()


def _plan(conn, query, params):
    return "\n".join(
        row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + query, params)
    )


def _touches(plan, verb, table):
    """True when a plan line is ``verb table`` (optionally with a suffix)."""
    for line in plan.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == verb and parts[1] == table:
            return True
    return False


@pytest.fixture
def seeded_db():
    conn = _make_db()
    _seed(conn)
    yield conn
    conn.close()


class TestServerListMembershipPlan:
    @pytest.mark.parametrize("query", [_USER_SERVERS_QUERY, _USER_SERVER_IDS_QUERY])
    def test_plan_drives_from_memberships(self, seeded_db, query):
        plan = _plan(seeded_db, query, (1, 100))
        assert _touches(plan, "SEARCH", "srv_members"), f"plan:\n{plan}"
        assert "idx_srv_members_user" in plan, f"plan:\n{plan}"
        assert _touches(plan, "SEARCH", "s"), f"plan:\n{plan}"
        assert not _touches(plan, "SCAN", "s"), (
            f"server list regressed to scanning the whole catalogue:\n{plan}"
        )

    def test_baseline_walks_every_server(self, seeded_db):
        # Before the rewrite the EXISTS form had no usable srv_servers index
        # for this filter, so the planner walked every non-deleted server
        # through idx_srv_servers_deleted and probed membership once per row
        # before sorting. This is the must-fail-before state the rewrite
        # removes.
        plan = _plan(seeded_db, OLD_SERVERS_QUERY, (1, 100))
        assert "idx_srv_servers_deleted" in plan, f"plan:\n{plan}"
        assert _touches(plan, "SEARCH", "s"), f"plan:\n{plan}"
        assert "idx_srv_members_user" not in plan, f"plan:\n{plan}"
        assert "USE TEMP B-TREE FOR ORDER BY" in plan, f"plan:\n{plan}"

    def test_both_reads_share_the_membership_shape(self):
        for query in (_USER_SERVERS_QUERY, _USER_SERVER_IDS_QUERY):
            normalized = " ".join(query.split())
            assert (
                "s.id IN ( SELECT server_id FROM srv_members WHERE user_id = ? )"
                in normalized
            )
            assert "EXISTS" not in normalized.upper()

    def test_rows_parity_with_exists(self, seeded_db):
        for user_id in (1, 2, 424242):
            for limit in (5, 100, 500):
                before = [
                    tuple(row)
                    for row in seeded_db.execute(OLD_SERVERS_QUERY, (user_id, limit))
                ]
                after = [
                    tuple(row)
                    for row in seeded_db.execute(_USER_SERVERS_QUERY, (user_id, limit))
                ]
                assert before == after

    def test_deleted_server_is_not_listed(self, seeded_db):
        ids = [row[0] for row in seeded_db.execute(_USER_SERVER_IDS_QUERY, (1, 100))]
        # user 1's memberships include server 2500, which is soft-deleted.
        assert 2500 not in ids
        assert ids, "seed must give user 1 at least one visible server"

    def test_ids_projection_matches_full_listing(self, seeded_db):
        full = [row[0] for row in seeded_db.execute(_USER_SERVERS_QUERY, (2, 50))]
        ids = [row[0] for row in seeded_db.execute(_USER_SERVER_IDS_QUERY, (2, 50))]
        assert ids == full
