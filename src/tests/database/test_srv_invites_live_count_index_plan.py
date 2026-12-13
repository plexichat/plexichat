"""Query-plan and result-parity guards for the live-invite count indexes (037).

Migration 036 indexed the invite list. The two single-scope live-count
probes that gate every invite mint when only one cap is enabled (the
advisory quota checks and the losing-insert re-probe; the fused probe
and the atomic INSERT's guard subqueries share these predicates)::

    SELECT EXISTS(SELECT 1 FROM (
      SELECT 1 FROM srv_invites
      WHERE inviter_id = ? AND revoked = 0 AND expires_at IS NULL
      UNION ALL
      SELECT 1 FROM srv_invites
      WHERE inviter_id = ? AND revoked = 0 AND expires_at > ?
      LIMIT 1 OFFSET ?) seg) AS breach
    SELECT EXISTS(SELECT 1 FROM (
      SELECT 1 FROM srv_invites
      WHERE server_id = ? AND revoked = 0 AND expires_at IS NULL
      UNION ALL
      SELECT 1 FROM srv_invites
      WHERE server_id = ? AND revoked = 0 AND expires_at > ?
      LIMIT 1 OFFSET ?) seg) AS breach

The derived tables carry an alias because PostgreSQL rejects a subquery in
FROM without one (SQLite accepts it), and these statements run on both.

The probes are the UNION ALL of the two expiry segments the 037 indexes seek
(the NULL run and the ``> now`` tail), stopping at the cap-th live row
(``LIMIT 1 OFFSET cap-1`` on the compound at the quota being checked):
callers only compare against that cap, so ``EXISTS`` is true iff the true
live count reaches ``cap`` -- exactly the verdict the former capped
``COUNT(*)`` form produced, without aggregating up to ``cap`` rows.

The inviter count had no index (full scan per mint, over a table that grows
without bound because expired-but-unrevoked rows are never reaped); the
server count used only the (server_id, revoked) prefix of the 036 index and
fetched the table row for every candidate to test expires_at. These tests
apply the real migration 037 to in-memory SQLite, assert both probes run as
covering-index searches, and check probe parity with the pre-037 baseline.
"""

import importlib.util
import sqlite3
from pathlib import Path

import pytest

import src.core.migrations.migrations as pkg
from src.core.servers.handlers.members.invites import (
    _ATOMIC_INVITE_INSERT_SQL,
    _LIVE_INVITE_CAP_BREACHES,
    _LIVE_INVITE_CAP_BREACH_BY_INVITER,
    _LIVE_INVITE_CAP_BREACH_BY_SERVER,
)
from src.core.security.hardening import require_identifier

INVITER_INDEX = "idx_srv_invites_inviter_revoked_expires"
SERVER_INDEX = "idx_srv_invites_server_revoked_expires"
NOW = 2_000_000

TABLE_DDL = (
    "CREATE TABLE srv_invites ("
    "id INTEGER PRIMARY KEY, code TEXT NOT NULL UNIQUE, "
    "server_id INTEGER NOT NULL, channel_id INTEGER NOT NULL, "
    "inviter_id INTEGER NOT NULL, max_age INTEGER DEFAULT 86400, "
    "max_uses INTEGER DEFAULT 0, uses INTEGER DEFAULT 0, "
    "temporary INTEGER DEFAULT 0, created_at INTEGER NOT NULL, "
    "expires_at INTEGER, revoked INTEGER DEFAULT 0)"
)

# Pre-037 state: the schema indexes exactly as of migration 036.
BASELINE_INDEX_DDL = (
    "CREATE INDEX idx_srv_invites_code ON srv_invites(code)",
    "CREATE INDEX idx_srv_invites_server ON srv_invites(server_id)",
    "CREATE INDEX idx_srv_invites_channel ON srv_invites(channel_id)",
    "CREATE INDEX idx_srv_invites_server_revoked_created "
    "ON srv_invites(server_id, revoked, created_at)",
)

# A cap far above any seeded count keeps the parity assertions meaningful
# breach checks; the threshold behaviour at a real (small) cap is covered
# by test_single_scope_probe_threshold_matches_uncapped below.
_UNCAPPED = 1_000_000_000

# Offset 0 (cap 1): both scopes have live seeded rows, so each probe
# returns breach=1 in the parity checks below.
PROBE_CASES = [
    (_LIVE_INVITE_CAP_BREACH_BY_INVITER, (7, 7, NOW, 0), INVITER_INDEX),
    (_LIVE_INVITE_CAP_BREACH_BY_SERVER, (7, 7, NOW, 0), SERVER_INDEX),
]

# The pre-segmentation predicate, kept as the reference oracle for the
# threshold-equivalence test.
_UNCAPPED_COUNT_BY_INVITER = (
    "SELECT COUNT(*) AS c FROM srv_invites "
    "WHERE inviter_id = ? AND revoked = 0 "
    "AND (expires_at IS NULL OR expires_at > ?)"
)
_UNCAPPED_COUNT_BY_SERVER = (
    "SELECT COUNT(*) AS c FROM srv_invites "
    "WHERE server_id = ? AND revoked = 0 "
    "AND (expires_at IS NULL OR expires_at > ?)"
)


def _load_migration():
    paths = sorted(
        Path(pkg.__file__).parent.glob("037_srv_invites_live_count_indexes.py")
    )
    assert len(paths) == 1, f"expected exactly one 037 count migration, got {paths}"
    spec = importlib.util.spec_from_file_location(paths[0].stem, paths[0])
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Db:
    """Minimal db facade: the migration only calls ``execute``."""

    def begin_transaction(self):
        import contextlib

        return contextlib.nullcontext(self)

    def rollback(self):
        pass

    def commit(self):
        pass

    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, params=None):
        return self.conn.execute(sql, params or ())


def _make_db(with_indexes):
    conn = sqlite3.connect(":memory:")
    conn.execute(TABLE_DDL)
    for ddl in BASELINE_INDEX_DDL:
        conn.execute(ddl)
    if with_indexes:
        _load_migration().up(_Db(conn))
    return conn


@pytest.fixture
def indexed_db():
    conn = _make_db(with_indexes=True)
    yield conn
    conn.close()


def _plan(conn, query, params):
    return "\n".join(
        row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + query, params)
    )


def _seed(conn):
    """Interleave servers/inviters/revoked/expiry over 20k rows.

    expires_at cycles NULL / past / future so the liveness predicate must be
    evaluated per row, as in production where expired rows are never reaped.
    """
    conn.executemany(
        "INSERT INTO srv_invites "
        "(id, code, server_id, channel_id, inviter_id, created_at, expires_at, revoked) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                i,
                f"code{i}",
                (i % 25) + 1,
                i % 500,
                (i % 300) + 1,
                100000 + i,
                None if i % 3 == 0 else (NOW - 1000 if i % 5 == 0 else NOW + 100000),
                1 if i % 7 == 0 else 0,
            )
            for i in range(1, 20001)
        ],
    )
    conn.execute("ANALYZE")
    conn.commit()


class TestSrvInvitesLiveCountIndexes:
    def test_index_definitions_are_static_identifiers(self):
        migration = _load_migration()
        covered = {(name, table, cols) for name, table, cols in migration.INDEXES}
        assert len(covered) == len(migration.INDEXES)
        assert {name for name, _t, _c in migration.INDEXES} == {
            INVITER_INDEX,
            SERVER_INDEX,
        }
        for name, table, columns in migration.INDEXES:
            require_identifier(name, "index name")
            require_identifier(table, "table name")
            assert columns
            for col in columns:
                require_identifier(col, "column name")

    def test_indexes_match_schema_definition(self):
        from src.core.servers.schema import SCHEMA

        for name, table, columns in _load_migration().INDEXES:
            definition = f"{table}({', '.join(columns)})"
            assert f"CREATE INDEX IF NOT EXISTS {name}\n    ON {definition}" in SCHEMA

    def test_up_is_idempotent(self, indexed_db):
        _load_migration().up(_Db(indexed_db))

    def test_down_drops_only_migration_indexes(self, indexed_db):
        _load_migration().down(_Db(indexed_db))
        remaining = {
            row[1] for row in indexed_db.execute("PRAGMA index_list('srv_invites')")
        }
        assert INVITER_INDEX not in remaining
        assert SERVER_INDEX not in remaining
        assert "idx_srv_invites_server_revoked_created" in remaining
        assert "idx_srv_invites_server" in remaining

    @pytest.mark.parametrize("query,params,index", PROBE_CASES)
    def test_plan_uses_covering_index(self, indexed_db, query, params, index):
        _seed(indexed_db)
        plan = _plan(indexed_db, query, params)
        assert f"USING COVERING INDEX {index}" in plan, f"plan:\n{plan}"
        assert "SCAN srv_invites" not in plan, (
            f"count regressed to a full scan:\n{plan}"
        )

    @pytest.mark.parametrize("query,params,index", PROBE_CASES)
    def test_baseline_plan_lacks_covering_index(self, query, params, index):
        # Must-fail-before state: inviter count full-scans; server count seeks
        # the 036 index but is not covering (table row needed for expires_at).
        conn = _make_db(with_indexes=False)
        try:
            _seed(conn)
            plan = _plan(conn, query, params)
            assert index not in plan, f"plan:\n{plan}"
        finally:
            conn.close()

    @pytest.mark.parametrize("query,params,index", PROBE_CASES)
    def test_probe_parity(self, query, params, index):
        baseline = _make_db(with_indexes=False)
        indexed = _make_db(with_indexes=True)
        try:
            _seed(baseline)
            _seed(indexed)
            before = baseline.execute(query, params).fetchone()[0]
            after = indexed.execute(query, params).fetchone()[0]
            assert before == after
            assert before > 0, "parity check needs live rows to be meaningful"
        finally:
            baseline.close()
            indexed.close()

    def test_single_scope_probe_threshold_matches_uncapped(self, indexed_db):
        # Each single-scope EXISTS probe stops at the cap-th live row, so
        # at any real cap its verdict must match the uncapped oracle's
        # ``exact >= cap`` -- exactly the verdict the former capped-count
        # form produced.
        _seed(indexed_db)
        exact_u = indexed_db.execute(_UNCAPPED_COUNT_BY_INVITER, (7, NOW)).fetchone()[0]
        exact_s = indexed_db.execute(_UNCAPPED_COUNT_BY_SERVER, (7, NOW)).fetchone()[0]
        assert exact_u > 10 and exact_s > 10, (
            "threshold check needs live rows to be meaningful"
        )
        for probe, exact in (
            (_LIVE_INVITE_CAP_BREACH_BY_INVITER, exact_u),
            (_LIVE_INVITE_CAP_BREACH_BY_SERVER, exact_s),
        ):
            for cap in (1, 3, 10, exact, exact + 1, _UNCAPPED):
                breach = indexed_db.execute(
                    probe, (7, 7, NOW, cap - 1)
                ).fetchone()[0]
                assert bool(breach) == (exact >= cap), f"cap={cap}"

    def test_fused_cap_breach_probe_matches_counts(self, indexed_db):
        # The fused probe (_LIVE_INVITE_CAP_BREACHES) replaces the two
        # sequential capped counts in _enforce_invite_quota and
        # _raise_active_invite_limit: it returns breach=1 iff the user
        # scope's true live count reaches its cap, else breach=2 iff the
        # server scope's does, else 0 (user-first precedence, matching the
        # sequential form's error order), for NULL-heavy and mixed scopes.
        _seed(indexed_db)
        exact_u = indexed_db.execute(_UNCAPPED_COUNT_BY_INVITER, (7, NOW)).fetchone()[0]
        exact_s = indexed_db.execute(_UNCAPPED_COUNT_BY_SERVER, (7, NOW)).fetchone()[0]
        assert exact_u > 10 and exact_s > 10
        for cap_u in (1, 3, exact_u, exact_u + 1):
            for cap_s in (1, exact_s, exact_s + 1):
                row = indexed_db.execute(
                    _LIVE_INVITE_CAP_BREACHES,
                    (7, 7, NOW, cap_u - 1, 7, 7, NOW, cap_s - 1),
                ).fetchone()
                expected = 1 if exact_u >= cap_u else (2 if exact_s >= cap_s else 0)
                assert row[0] == expected, (cap_u, cap_s)

    def _atomic_insert_params(self, cap_u, cap_s, user=7, server=7):
        # Bindings mirror create_invite: row values, then per scope
        # (cap, scope, scope, now, max(cap - 1, 0) offset).
        return (
            99999,
            "atomic-probe",
            server,
            1,
            user,
            86400,
            0,
            0,
            NOW,
            None,
            cap_u,
            user,
            user,
            NOW,
            max(cap_u - 1, 0),
            cap_s,
            server,
            server,
            NOW,
            max(cap_s - 1, 0),
        )

    def test_atomic_insert_guard_matches_uncapped_oracle(self, indexed_db):
        # The authoritative INSERT guard probes each scope with EXISTS
        # (... LIMIT 1 OFFSET cap-1), true iff that scope's true live
        # count reaches its cap: the row lands iff each scope's true live
        # count is below its cap, with a non-positive cap disabling that
        # scope.
        _seed(indexed_db)
        exact_u = indexed_db.execute(_UNCAPPED_COUNT_BY_INVITER, (7, NOW)).fetchone()[0]
        exact_s = indexed_db.execute(_UNCAPPED_COUNT_BY_SERVER, (7, NOW)).fetchone()[0]
        assert exact_u > 10 and exact_s > 10
        cases = [
            (exact_u + 1, exact_s + 1, 1),
            (exact_u, exact_s + 1, 0),
            (exact_u + 1, exact_s, 0),
            (exact_u, exact_s, 0),
            (1, 1, 0),
            (0, 0, 1),
            (-5, 0, 1),
            (0, exact_s, 0),
            (exact_u, 0, 0),
        ]
        for cap_u, cap_s, expected in cases:
            indexed_db.execute("SAVEPOINT atomic_probe")
            try:
                cursor = indexed_db.execute(
                    _ATOMIC_INVITE_INSERT_SQL,
                    self._atomic_insert_params(cap_u, cap_s),
                )
                assert cursor.rowcount == expected, (cap_u, cap_s)
            finally:
                indexed_db.execute("ROLLBACK TO atomic_probe")
                indexed_db.execute("RELEASE atomic_probe")

    def test_atomic_insert_guard_uses_covering_indexes(self, indexed_db):
        _seed(indexed_db)
        plan = _plan(
            indexed_db, _ATOMIC_INVITE_INSERT_SQL, self._atomic_insert_params(25, 100)
        )
        assert f"USING COVERING INDEX {INVITER_INDEX}" in plan, f"plan:\n{plan}"
        assert f"USING COVERING INDEX {SERVER_INDEX}" in plan, f"plan:\n{plan}"
        assert "SCAN srv_invites" not in plan, f"plan:\n{plan}"

    def test_fused_cap_breach_probe_uses_covering_indexes(self, indexed_db):
        _seed(indexed_db)
        plan = _plan(
            indexed_db, _LIVE_INVITE_CAP_BREACHES, (7, 7, NOW, 24, 7, 7, NOW, 99)
        )
        assert f"USING COVERING INDEX {INVITER_INDEX}" in plan, f"plan:\n{plan}"
        assert f"USING COVERING INDEX {SERVER_INDEX}" in plan, f"plan:\n{plan}"
        assert "SCAN srv_invites" not in plan, f"plan:\n{plan}"

    @pytest.mark.parametrize("query,params,index", PROBE_CASES)
    def test_real_schema_probes_are_covering(self, query, params, index):
        from src.core.database.core.schema_splitter import split_sql_statements
        from src.core.servers.schema import SCHEMA

        conn = sqlite3.connect(":memory:")
        try:
            for statement in split_sql_statements(SCHEMA):
                conn.execute(statement)
            _seed(conn)
            plan = _plan(conn, query, params)
            assert f"USING COVERING INDEX {index}" in plan, (
                f"fresh-install plan:\n{plan}"
            )
        finally:
            conn.close()
